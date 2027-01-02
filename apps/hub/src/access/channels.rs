//! Single-use channel gates, slot capacity accounting, and transport wrappers.
//! Every pending or active attempt retains its slot until the last local
//! holder drops, while revocation stops local handoff immediately.
use std::{
    collections::HashMap,
    io::{self, IoSlice},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    thread::{self, Thread},
    time::Duration,
};

#[cfg(test)]
use rusqlite::{OptionalExtension, params};
use russh::keys::PublicKey;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
    time::{Instant, sleep_until},
};

use super::{
    Access, Owner, Revoke, TransactionOutcome, audit_failure,
    clock::{Clock, Expiry, Time},
    contract::*,
    identity::{Identity, Method},
};
use crate::{
    audit::Event,
    security::{self, id},
    server::{BindError, CUMULATIVE_WRITE_TIMEOUT, ConnGate},
    store::DirectoryLock,
    targets::{self, BindingKey, PreparedTarget, TargetState},
};

const CAPACITY: usize = 128;
const FILE_CAPACITY: usize = 8;
const OPEN_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ATTEMPT_LIFETIME: Duration = Duration::from_secs(60 * 60);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChannelKind {
    File,
    #[cfg(test)]
    Stream,
}

#[derive(Clone)]
pub(crate) enum Evidence {
    Request {
        credentials: Credentials,
        membership_id: Option<String>,
    },
    // A trusted verifier has verified a fresh proof for this registration.
    #[cfg(test)]
    Ssh { registration: String, key: String },
}

#[derive(Clone)]
struct ChannelBinding {
    user: Identity,
    grant: String,
    history: String,
    space_id: String,
    environment_id: String,
    binding_id: String,
    generation: u64,
    guest_run_id: String,
    kind: ChannelKind,
}

impl ChannelBinding {
    fn event(&self, action: &'static str, attempt: &str) -> Event {
        let mut event = Event::new(action);
        self.user.identify(&mut event);
        event.attempt = Some(attempt.to_owned());
        event.space = Some(self.space_id.clone());
        event.target = Some(self.environment_id.clone());
        event.subject = Some(self.binding_id.clone());
        event.grant = Some(self.grant.clone());
        event
    }

    fn matches_key(&self, key: &BindingKey) -> bool {
        self.space_id == key.space_id
            && self.environment_id == key.environment_id
            && self.binding_id == key.binding_id
    }
}

enum Phase {
    Pending,
    Active,
    Stopped(&'static str),
}

struct GateState {
    phase: Phase,
    stop_emitted: bool,
    local_closed: bool,
    wakers: Vec<Waker>,
    conn_abort: Option<watch::Sender<bool>>,
}

pub(crate) struct Gate {
    binding: ChannelBinding,
    state: Mutex<GateState>,
    open_until: Duration,
    attempt_until: Option<Duration>,
    expiry: Option<Expiry>,
    clock: Clock,
    owner: watch::Receiver<()>,
    worker: Thread,
    stopped: watch::Sender<bool>,
    registry_dirty: Arc<AtomicBool>,
}

impl Gate {
    fn stop_locked(&self, state: &mut GateState, reason: &'static str) {
        if !matches!(state.phase, Phase::Stopped(_)) {
            state.phase = Phase::Stopped(reason);
            self.stopped.send_replace(true);
            self.registry_dirty.store(true, Ordering::Release);
            if reason != "completed"
                && let Some(abort) = &state.conn_abort
            {
                abort.send_replace(true);
            }
            for waker in state.wakers.drain(..) {
                waker.wake();
            }
            self.worker.unpark();
        }
    }

    pub(crate) fn stop(&self, reason: &'static str) {
        let mut state = self.state.lock().unwrap();
        // Check expiry and owner liveness first so an already-expired session
        // or lost owner is never masked as a generic cancellation.
        self.check_locked(&mut state, self.clock.read());
        self.stop_locked(&mut state, reason);
    }

    fn check_locked(&self, state: &mut GateState, now: Time) -> bool {
        let session_ended = self.expiry.as_ref().is_some_and(|e| e.expired(now));
        if self.owner.has_changed().unwrap_or(true) {
            self.stop_locked(state, "shutdown");
        } else if session_ended
            || self.attempt_until.is_some_and(|limit| now.boot >= limit)
            || (matches!(state.phase, Phase::Pending) && now.boot >= self.open_until)
        {
            self.stop_locked(state, "expired");
        }
        !matches!(state.phase, Phase::Stopped(_))
    }

    pub(crate) fn is_alive(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        self.check_locked(&mut state, self.clock.read())
    }

    #[cfg(test)]
    pub(crate) fn test_active() -> (Arc<Self>, Arc<SlotHolder>, watch::Sender<()>) {
        use super::identity::Method;
        let (owner_tx, owner_rx) = watch::channel(());
        let (stopped_tx, _) = watch::channel(false);
        let clock = Clock::default();
        let binding = ChannelBinding {
            user: Identity {
                actor: "actor".into(),
                method: Method::Personal,
                credential: "cred".into(),
                scope: None,
            },
            grant: "grant".into(),
            history: "history".into(),
            space_id: "00000000000000000000000000000001".into(),
            environment_id: "00000000000000000000000000000002".into(),
            binding_id: "00000000000000000000000000000003".into(),
            generation: 1,
            guest_run_id: "SHA256:test".into(),
            kind: ChannelKind::File,
        };
        let gate = Arc::new(Self {
            binding,
            state: Mutex::new(GateState {
                phase: Phase::Active,
                stop_emitted: false,
                local_closed: false,
                wakers: Vec::new(),
                conn_abort: None,
            }),
            open_until: Duration::from_secs(30),
            attempt_until: None,
            expiry: None,
            clock,
            owner: owner_rx,
            worker: thread::current(),
            stopped: stopped_tx,
            registry_dirty: Arc::new(AtomicBool::new(false)),
        });
        let holder = Arc::new(SlotHolder {
            gate: gate.clone(),
            _lock: Arc::new(DirectoryLock::test_dummy()),
        });
        (gate, holder, owner_tx)
    }

    pub(crate) fn is_stopped(&self) -> bool {
        !self.is_alive()
    }

    pub(crate) fn stop_reason(&self) -> Option<&'static str> {
        let mut state = self.state.lock().unwrap();
        self.check_locked(&mut state, self.clock.read());
        match state.phase {
            Phase::Stopped(reason) => Some(reason),
            _ => None,
        }
    }

    pub(crate) fn subscribe_stopped(&self) -> watch::Receiver<bool> {
        self.stopped.subscribe()
    }

    pub(crate) async fn stopped(&self) {
        let mut signal = self.stopped.subscribe();
        let _ = signal.wait_for(|&stopped| stopped).await;
    }

    pub(crate) fn attach_conn_abort(&self, abort: watch::Sender<bool>) -> bool {
        let mut state = self.state.lock().unwrap();
        if self.check_locked(&mut state, self.clock.read()) && matches!(state.phase, Phase::Active)
        {
            state.conn_abort = Some(abort);
            true
        } else {
            false
        }
    }

    fn check_opening(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        if self.check_locked(&mut state, self.clock.read()) && matches!(state.phase, Phase::Pending)
        {
            Ok(())
        } else {
            Err(NOT_FOUND)
        }
    }

    fn activate(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        if self.check_locked(&mut state, self.clock.read()) && matches!(state.phase, Phase::Pending)
        {
            state.phase = Phase::Active;
            return Ok(());
        }
        Err(NOT_FOUND)
    }

    fn poll_with_phase<R>(
        &self,
        cx: &mut Context<'_>,
        require_active: bool,
        f: impl FnOnce(&mut Context<'_>) -> Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>> {
        let mut state = self.state.lock().unwrap();
        if !self.check_locked(&mut state, self.clock.read()) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        if require_active && !matches!(state.phase, Phase::Active) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let poll = f(cx);
        if poll.is_pending() && !state.wakers.iter().any(|w| w.will_wake(cx.waker())) {
            if state.wakers.len() >= 16 {
                state.wakers.remove(0);
            }
            state.wakers.push(cx.waker().clone());
        }
        poll
    }

    /// Execute a short non-blocking I/O poll under the gate lock only while `Active`
    /// (used by `GatedTcpStream` after HTTP response commit).
    pub(crate) fn poll_active_io<R>(
        &self,
        cx: &mut Context<'_>,
        f: impl FnOnce(&mut Context<'_>) -> Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>> {
        self.poll_with_phase(cx, true, f)
    }
}

/// Retains one channel slot and the installation lock until the last local
/// holder (HTTP socket, SSH transport, or handler) has dropped.
pub(crate) struct SlotHolder {
    gate: Arc<Gate>,
    _lock: Arc<DirectoryLock>,
}

impl Drop for SlotHolder {
    fn drop(&mut self) {
        {
            let mut state = self.gate.state.lock().unwrap();
            self.gate.check_locked(&mut state, self.gate.clock.read());
            if !matches!(state.phase, Phase::Stopped(_)) {
                self.gate.stop_locked(&mut state, "cancelled");
            }
            state.local_closed = true;
        }
        self.gate.registry_dirty.store(true, Ordering::Release);
        self.gate.worker.unpark();
    }
}

/// Tracks active background SSH / streaming tasks so Hub shutdown drains them
/// within the shared network grace period without lost wakeups.
pub(crate) struct TaskTracker {
    active: watch::Sender<usize>,
}

impl Default for TaskTracker {
    fn default() -> Self {
        Self {
            active: watch::channel(0).0,
        }
    }
}

pub(crate) struct TaskGuard {
    tracker: Arc<TaskTracker>,
}

impl TaskTracker {
    pub(crate) fn guard(self: &Arc<Self>) -> TaskGuard {
        self.active.send_modify(|n| *n += 1);
        TaskGuard {
            tracker: self.clone(),
        }
    }

    pub(crate) async fn wait_drained(&self) {
        let mut rx = self.active.subscribe();
        let _ = rx.wait_for(|&count| count == 0).await;
    }

    #[cfg(test)]
    pub(crate) fn active_count(&self) -> usize {
        *self.active.borrow()
    }
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.tracker.active.send_modify(|n| *n -= 1);
    }
}

/// Wraps an `AsyncRead + AsyncWrite` stream with per-poll gate checks and slot
/// retention. When `require_active` is false, it runs from `Pending` through
/// `Active` (for `GatedIo::for_ssh` before `russh::client::connect_stream`).
pub(crate) struct GatedIo<S> {
    inner: S,
    gate: Arc<Gate>,
    _holder: Arc<SlotHolder>,
    _task: Option<TaskGuard>,
    require_active: bool,
}

impl<S> GatedIo<S> {
    fn for_ssh(inner: S, gate: Arc<Gate>, holder: Arc<SlotHolder>, task: TaskGuard) -> Self {
        Self {
            inner,
            gate,
            _holder: holder,
            _task: Some(task),
            require_active: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_active(
        inner: S,
        gate: Arc<Gate>,
        holder: Arc<SlotHolder>,
        task: Option<TaskGuard>,
    ) -> Self {
        Self {
            inner,
            gate,
            _holder: holder,
            _task: task,
            require_active: true,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for GatedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.gate.poll_with_phase(cx, this.require_active, |cx| {
            Pin::new(&mut this.inner).poll_read(cx, buf)
        })
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GatedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        this.gate.poll_with_phase(cx, this.require_active, |cx| {
            Pin::new(&mut this.inner).poll_write(cx, buf)
        })
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        this.gate.poll_with_phase(cx, this.require_active, |cx| {
            Pin::new(&mut this.inner).poll_write_vectored(cx, bufs)
        })
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.gate.poll_with_phase(cx, this.require_active, |cx| {
            Pin::new(&mut this.inner).poll_flush(cx)
        })
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.gate.poll_with_phase(cx, this.require_active, |cx| {
            Pin::new(&mut this.inner).poll_shutdown(cx)
        })
    }
}

// The database owner alone admits and removes attempts. The controller
// shares only the ability to stop them. No lock spans a database call.
#[derive(Default)]
pub(crate) struct Registry {
    slots: Mutex<Slots>,
    dirty: Arc<AtomicBool>,
}

#[derive(Default)]
struct Slots {
    entries: HashMap<String, Arc<Gate>>,
    file_count: usize,
    stopping: bool,
}

impl Registry {
    pub(crate) fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::AcqRel)
    }

    pub(crate) fn stopping(&self) -> bool {
        self.slots.lock().unwrap().stopping
    }

    fn has_capacity(&self, kind: ChannelKind) -> bool {
        let slots = self.slots.lock().unwrap();
        if slots.stopping || slots.entries.len() >= CAPACITY {
            return false;
        }
        kind != ChannelKind::File || slots.file_count < FILE_CAPACITY
    }

    fn admit(&self, attempt: String, gate: Arc<Gate>) {
        let mut slots = self.slots.lock().unwrap();
        if slots.stopping {
            gate.stop("shutdown");
        }
        if gate.binding.kind == ChannelKind::File {
            slots.file_count += 1;
        }
        slots.entries.insert(attempt, gate);
    }

    fn contains(&self, attempt: &str, gate: &Arc<Gate>) -> bool {
        self.slots
            .lock()
            .unwrap()
            .entries
            .get(attempt)
            .is_some_and(|registered| Arc::ptr_eq(registered, gate))
    }

    // Stop local handoff as soon as the owner resolves the exact grant.
    // Even a rolled-back revocation requires a new opening decision.
    pub(super) fn revoke(&self, revocation: Revoke<'_>) {
        for entry in self.slots.lock().unwrap().entries.values() {
            if revocation.matches(&entry.binding.user, &entry.binding.grant) {
                entry.stop("revoked");
            }
        }
    }

    pub(crate) fn retire(&self, key: &BindingKey) {
        for entry in self.slots.lock().unwrap().entries.values() {
            if entry.binding.matches_key(key) {
                entry.stop("target_changed");
            }
        }
    }

    pub(crate) fn stop(&self) {
        let mut slots = self.slots.lock().unwrap();
        slots.stopping = true;
        self.dirty.store(true, Ordering::Release);
        for entry in slots.entries.values() {
            entry.stop("shutdown");
        }
    }

    pub(crate) fn cleanup(&self, now: Time, events: &mut Vec<Event>) -> bool {
        let mut slots = self.slots.lock().unwrap();
        let was_stopping = slots.stopping;
        let mut closed_files = 0usize;
        slots.entries.retain(|attempt, gate| {
            let mut state = gate.state.lock().unwrap();
            gate.check_locked(&mut state, now);
            let Phase::Stopped(reason) = state.phase else {
                return true;
            };
            if !state.stop_emitted {
                state.stop_emitted = true;
                let mut event = gate.binding.event("stop", attempt);
                event.reason = reason;
                events.push(event);
            }
            if state.local_closed {
                let mut event = gate.binding.event("close", attempt);
                event.reason = reason;
                events.push(event);
                if gate.binding.kind == ChannelKind::File {
                    closed_files += 1;
                }
                false
            } else {
                true
            }
        });
        slots.file_count = slots.file_count.saturating_sub(closed_files);
        was_stopping
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.slots.lock().unwrap().entries.len()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileOpKind {
    Probe,
    List,
    Read,
}

impl FileOpKind {
    const fn action(self) -> &'static str {
        match self {
            Self::Probe => "probe_files",
            Self::List => "list_files",
            Self::Read => "read_file",
        }
    }

    pub(crate) const fn is_probe(self) -> bool {
        matches!(self, Self::Probe)
    }
}

#[derive(Clone)]
pub(crate) enum FileOp {
    Probe {
        membership_id: Option<String>,
    },
    List {
        binding: FileBindingInput,
        root_id: String,
        path_b64: String,
        membership_id: Option<String>,
    },
    Read {
        binding: FileBindingInput,
        root_id: String,
        path_b64: String,
        membership_id: Option<String>,
    },
}

impl FileOp {
    pub(crate) const fn kind(&self) -> FileOpKind {
        match self {
            Self::Probe { .. } => FileOpKind::Probe,
            Self::List { .. } => FileOpKind::List,
            Self::Read { .. } => FileOpKind::Read,
        }
    }

    const fn action(&self) -> &'static str {
        self.kind().action()
    }

    fn membership_id(&self) -> Option<&str> {
        match self {
            Self::Probe { membership_id }
            | Self::List { membership_id, .. }
            | Self::Read { membership_id, .. } => membership_id.as_deref(),
        }
    }
}

pub(crate) enum FileAdmission {
    ImmediateProbe(FileProbeResult),
    Error(Error),
    Pending(Box<PendingChannel>),
}

#[derive(Clone, Copy)]
pub(crate) enum PreCommitOutcome {
    ProbeOk,
    Domain(Error),
    UnexpectedHostKey,
    FilesUnavailable,
    SourceFailed,
    SourceTimeout,
    Stopped,
}

pub(crate) enum PreCommitReply {
    Probe(FileProbeResult),
    Error(Error),
}

/// Disarmable guard ensuring unexpected drops of `PendingChannel` or
/// `ActiveChannel` (e.g. pre-commit client disconnect or queue overflow)
/// immediately stop `Gate` so background `GatedIo` tasks exit and free slots.
struct DisarmStop(Option<Arc<Gate>>);

impl DisarmStop {
    fn armed(gate: Arc<Gate>) -> Self {
        Self(Some(gate))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for DisarmStop {
    fn drop(&mut self) {
        if let Some(gate) = self.0.take() {
            gate.stop("cancelled");
        }
    }
}

struct ChannelParts {
    attempt: String,
    gate: Arc<Gate>,
    disarm: DisarmStop,
    holder: Arc<SlotHolder>,
    proof: Evidence,
    target: Arc<PreparedTarget>,
}

pub(crate) struct PendingChannel(ChannelParts);

pub(crate) struct ActiveChannel(ChannelParts);

pub(crate) enum ActivateFailure {
    Unavailable,
    Stopped(PreCommitOutcome),
}

#[cfg(test)]
pub(crate) struct ClosedReceipt {
    event: Event,
    history: String,
}

#[cfg(test)]
impl ClosedReceipt {
    pub(crate) async fn confirm(self, access: &Access) -> Result<()> {
        access
            .call(false, move |owner| {
                owner.transact_outcome(self.event, |owner, _| {
                    if self.history != owner.history {
                        return Ok(TransactionOutcome::Deny(NOT_FOUND));
                    }
                    Ok(TransactionOutcome::Commit {
                        value: (),
                        extra_events: Vec::new(),
                    })
                })
            })
            .await
    }
}

impl PendingChannel {
    #[cfg(test)]
    pub(crate) fn gate(&self) -> &Arc<Gate> {
        &self.0.gate
    }

    #[cfg(test)]
    pub(crate) fn attempt(&self) -> &str {
        &self.0.attempt
    }

    #[cfg(test)]
    pub(crate) fn holder(&self) -> &Arc<SlotHolder> {
        &self.0.holder
    }

    pub(crate) fn target(&self) -> &PreparedTarget {
        &self.0.target
    }

    pub(crate) fn is_stopped(&self) -> bool {
        self.0.gate.is_stopped()
    }

    pub(crate) async fn stopped(&self) {
        self.0.gate.stopped().await;
    }

    pub(crate) fn wrap_ssh<S>(&self, stream: S, tracker: &Arc<TaskTracker>) -> Option<GatedIo<S>> {
        if self.0.gate.is_stopped() {
            return None;
        }
        Some(GatedIo::for_ssh(
            stream,
            self.0.gate.clone(),
            self.0.holder.clone(),
            tracker.guard(),
        ))
    }

    pub(crate) fn stop_and_drop(mut self, reason: &'static str) {
        self.0.gate.stop(reason);
        self.0.disarm.disarm();
    }

    /// Re-verify binding and host key inside `Owner`, commit `open (allowed)`,
    /// and transition the gate `Pending -> Active` upon delivery (keeping
    /// undelivered replies covered by `open_until`). When `open_deadline` is
    /// provided, enforces it both while queued and inside `Owner` prior to
    /// committing `open`, avoiding spurious `open (denied, not_found)` rows.
    pub(crate) async fn activate_until(
        self,
        access: &Access,
        observed_host_key: PublicKey,
        open_deadline: Option<Instant>,
    ) -> std::result::Result<ActiveChannel, Box<(Self, ActivateFailure)>> {
        let attempt_clone = self.0.attempt.clone();
        let gate_clone = self.0.gate.clone();
        let holder_owner = self.0.holder.clone();
        let proof_clone = self.0.proof.clone();

        let owner_call = access.call(false, move |owner| {
            // Keep `SlotHolder` alive for the full Owner closure so outer
            // cancellation cannot mark `local_closed` and emit terminal `close`
            // before this queued `activate_until` decision finishes.
            let _holder_owner = holder_owner;
            let before = &gate_clone.binding;
            if before.history != owner.history {
                gate_clone.stop("cancelled");
                return Err(NOT_FOUND);
            }
            if owner.channels.stopping() {
                gate_clone.stop("shutdown");
                return Err(UNAVAILABLE);
            }
            if open_deadline.is_some_and(|d| Instant::now() >= d)
                || gate_clone.stop_reason() == Some("source_timeout")
            {
                gate_clone.stop("source_timeout");
                return Err(SOURCE_TIMEOUT);
            }
            let event = before.event("open", &attempt_clone);
            let precheck = (|| {
                if !owner.channels.contains(&attempt_clone, &gate_clone) {
                    return Err(Some(NOT_FOUND));
                }
                if let Err(error) = gate_clone.check_opening() {
                    return Err(match gate_clone.stop_reason() {
                        Some("shutdown") | Some("cancelled") => None,
                        Some("source_timeout") => Some(SOURCE_TIMEOUT),
                        _ => Some(error),
                    });
                }
                owner
                    .verify_existing_binding(before, &proof_clone, &observed_host_key)
                    .map_err(Some)?;
                Ok(())
            })();
            if let Err(denial) = precheck {
                if denial == Some(SOURCE_TIMEOUT) {
                    gate_clone.stop("source_timeout");
                    return Err(SOURCE_TIMEOUT);
                }
                gate_clone.stop("cancelled");
                // Record the open denial using the UNMUTATED original binding event.
                return Err(match denial {
                    Some(error) => owner.deny(event, error),
                    None => UNAVAILABLE,
                });
            }
            let tx_outcome: std::result::Result<(), Option<Error>> = (|| {
                let tx = owner.db.unchecked_transaction().map_err(|_| {
                    audit_failure();
                    None
                })?;
                if let Err(error) = owner.check_installation() {
                    drop(tx);
                    return Err(Some(error));
                }
                if owner.record(&event).is_err() {
                    drop(tx);
                    return Err(None);
                }
                #[cfg(test)]
                if let Some(pause) = owner.opening_pause.take() {
                    pause.wait();
                }
                if owner.channels.stopping() {
                    let _ = tx.rollback();
                    gate_clone.stop("shutdown");
                    return Err(None);
                }
                if open_deadline.is_some_and(|d| Instant::now() >= d)
                    || gate_clone.stop_reason() == Some("source_timeout")
                {
                    let _ = tx.rollback();
                    gate_clone.stop("source_timeout");
                    return Err(Some(SOURCE_TIMEOUT));
                }
                if let Err(error) = gate_clone.check_opening() {
                    let _ = tx.rollback();
                    return Err(match gate_clone.stop_reason() {
                        Some("shutdown") | Some("cancelled") => None,
                        Some("source_timeout") => Some(SOURCE_TIMEOUT),
                        _ => Some(error),
                    });
                }
                tx.commit().map_err(|_| {
                    audit_failure();
                    None
                })
            })();
            if let Err(denial) = tx_outcome {
                if denial == Some(SOURCE_TIMEOUT) {
                    gate_clone.stop("source_timeout");
                    return Err(SOURCE_TIMEOUT);
                }
                gate_clone.stop("cancelled");
                return Err(match denial {
                    Some(error) => owner.deny(event, error),
                    None => UNAVAILABLE,
                });
            }
            Ok(())
        });

        let wait_deadline = async {
            match open_deadline {
                Some(deadline) => sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };

        let result = tokio::select! {
            biased;
            res = owner_call => match res {
                Ok(()) => Ok(()),
                Err(UNAVAILABLE) => Err(ActivateFailure::Unavailable),
                Err(SOURCE_TIMEOUT) => Err(ActivateFailure::Stopped(PreCommitOutcome::SourceTimeout)),
                Err(_) => Err(ActivateFailure::Stopped(PreCommitOutcome::Stopped)),
            },
            _ = wait_deadline => {
                self.0.gate.stop("source_timeout");
                Err(ActivateFailure::Stopped(PreCommitOutcome::SourceTimeout))
            }
        };

        match result {
            Ok(()) => {
                if open_deadline.is_some_and(|d| Instant::now() >= d) {
                    self.0.gate.stop("source_timeout");
                    return Err(Box::new((
                        self,
                        ActivateFailure::Stopped(PreCommitOutcome::SourceTimeout),
                    )));
                }
                if self.0.gate.activate().is_err() {
                    return Err(Box::new((
                        self,
                        ActivateFailure::Stopped(PreCommitOutcome::Stopped),
                    )));
                }
                Ok(ActiveChannel(self.0))
            }
            Err(failure) => Err(Box::new((self, failure))),
        }
    }

    #[cfg(test)]
    pub(crate) async fn activate(
        self,
        access: &Access,
        observed_host_key: PublicKey,
    ) -> Result<ActiveChannel> {
        match self.activate_until(access, observed_host_key, None).await {
            Ok(active) => Ok(active),
            Err(err) => match *err {
                (pending, ActivateFailure::Unavailable) => {
                    pending.stop_and_drop("cancelled");
                    Err(UNAVAILABLE)
                }
                (pending, ActivateFailure::Stopped(_)) => {
                    pending.stop_and_drop("cancelled");
                    Err(NOT_FOUND)
                }
            },
        }
    }

    pub(crate) async fn finalize_before_commit(
        mut self,
        access: &Access,
        op: FileOpKind,
        outcome: PreCommitOutcome,
    ) -> PreCommitReply {
        self.0.gate.stop(stop_reason_for(outcome));
        self.0.disarm.disarm();
        finalize_attempt(access, op, self.0, outcome).await
    }
}

impl ActiveChannel {
    pub(crate) fn gate(&self) -> &Arc<Gate> {
        &self.0.gate
    }

    pub(crate) fn holder(&self) -> &Arc<SlotHolder> {
        &self.0.holder
    }

    pub(crate) fn target(&self) -> &PreparedTarget {
        &self.0.target
    }

    /// Disarm the pre-commit cancellation guard and drop the handle once the
    /// stream body / pump has explicitly latched its terminal stop state.
    pub(crate) fn disarm_and_drop(mut self) {
        self.0.disarm.disarm();
    }

    #[cfg(test)]
    pub(crate) fn receipt(&self) -> ClosedReceipt {
        ClosedReceipt {
            event: self.0.gate.binding.event("confirmed", &self.0.attempt),
            history: self.0.gate.binding.history.clone(),
        }
    }

    /// Re-verify original access, target binding, and deadlines, commit
    /// `confirmed` to SQLite, and bind `conn_gate` atomically inside `Owner`
    /// right after commit (used for `list` and `read` with N <= 65536).
    pub(crate) async fn confirm_and_bind(
        mut self,
        access: &Access,
        op: FileOpKind,
        conn_gate: &ConnGate,
        request_received_at: Instant,
        pre_commit_deadline: Instant,
    ) -> std::result::Result<(Arc<Gate>, Arc<SlotHolder>), Error> {
        let attempt = self.0.attempt.clone();
        let gate = self.0.gate.clone();
        let holder = self.0.holder.clone();
        let proof = self.0.proof.clone();
        let conn = conn_gate.clone();
        let result = access
            .call(false, move |owner| {
                let before = &gate.binding;
                if owner.channels.stopping() || before.history != owner.history {
                    gate.stop("shutdown");
                    return Err(UNAVAILABLE);
                }
                if !conn.is_available() {
                    gate.stop("disconnected");
                    return Err(UNAVAILABLE);
                }
                if gate.stop_reason() == Some("cancelled") {
                    return Err(UNAVAILABLE);
                }
                let base_event = before.event(op.action(), &attempt);
                let committed = owner.transact_outcome(base_event, |owner, event| {
                    if let Err(err) = owner.check_pre_commit_access(before, &proof) {
                        return Ok(deny_commit(event, err));
                    }
                    if let Err(err) = match owner.classify_target(before) {
                        TargetMatch::Same(_) => Ok(()),
                        other => Err(target_mismatch_error(other)),
                    } {
                        return Ok(deny_commit(event, err));
                    }
                    let now = Instant::now();
                    if now >= pre_commit_deadline
                        || now >= request_received_at + CUMULATIVE_WRITE_TIMEOUT
                    {
                        gate.stop("source_timeout");
                        return Ok(deny_commit(event, SOURCE_TIMEOUT));
                    }
                    if let Some(reason) = gate.stop_reason() {
                        if matches!(reason, "cancelled" | "shutdown") {
                            return Ok(TransactionOutcome::Deny(UNAVAILABLE));
                        }
                        return Ok(deny_commit(event, stopped_reason_error(reason)));
                    }
                    event.action = "confirmed";
                    event.result = "allowed";
                    event.reason = "ok";
                    Ok(TransactionOutcome::Commit {
                        value: Ok(()),
                        extra_events: Vec::new(),
                    })
                });
                committed
                    .flatten()
                    .inspect_err(|_| gate.stop("cancelled"))?;
                // Bind the HTTP socket gate immediately inside Owner after `tx.commit()`
                // so no revocation or shutdown can interleave between `confirmed` and bind.
                match conn.bind(gate.clone(), holder, request_received_at) {
                    Ok(_bound) => Ok(()),
                    Err(BindError::CumulativeTimeout) => {
                        gate.stop("source_timeout");
                        conn.abort();
                        Err(SOURCE_TIMEOUT)
                    }
                    Err(BindError::GateStopped) => {
                        conn.abort();
                        Err(stopped_gate_error(&gate))
                    }
                    Err(BindError::ConnectionUnavailable) => {
                        gate.stop("disconnected");
                        conn.abort();
                        Err(UNAVAILABLE)
                    }
                }
            })
            .await;
        match result {
            Ok(()) => {
                self.0.disarm.disarm();
                Ok((self.0.gate, self.0.holder))
            }
            Err(err) => {
                self.0.gate.stop("cancelled");
                self.0.disarm.disarm();
                Err(err)
            }
        }
    }

    /// Strictly commit `confirmed` while the stream is active (used right before
    /// releasing the held 64 KiB tail of a large file transfer).
    pub(crate) async fn confirm_live(&self, access: &Access) -> Result<()> {
        let gate = self.0.gate.clone();
        let event = self.0.gate.binding.event("confirmed", &self.0.attempt);
        let history = self.0.gate.binding.history.clone();
        access
            .call(false, move |owner| {
                if owner.channels.stopping() || history != owner.history || !gate.is_alive() {
                    return Err(UNAVAILABLE);
                }
                owner.transact_outcome(event, |_, _| {
                    Ok(TransactionOutcome::Commit {
                        value: (),
                        extra_events: Vec::new(),
                    })
                })
            })
            .await
    }

    pub(crate) async fn finalize_before_commit(
        mut self,
        access: &Access,
        op: FileOpKind,
        outcome: PreCommitOutcome,
    ) -> PreCommitReply {
        if !matches!(outcome, PreCommitOutcome::ProbeOk) {
            self.0.gate.stop(stop_reason_for(outcome));
            self.0.disarm.disarm();
        }
        finalize_attempt(access, op, self.0, outcome).await
    }
}

fn stop_reason_for(outcome: PreCommitOutcome) -> &'static str {
    match outcome {
        PreCommitOutcome::ProbeOk => "completed",
        PreCommitOutcome::Domain(err) => err.code,
        PreCommitOutcome::UnexpectedHostKey => "guest_identity",
        PreCommitOutcome::FilesUnavailable => "files_unavailable",
        PreCommitOutcome::SourceFailed => "source_failed",
        PreCommitOutcome::SourceTimeout => "source_timeout",
        PreCommitOutcome::Stopped => "cancelled",
    }
}

fn deny_commit(
    event: &mut Event,
    err: Error,
) -> TransactionOutcome<std::result::Result<(), Error>> {
    event.result = "denied";
    event.reason = err.code;
    TransactionOutcome::Commit {
        value: Err(err),
        extra_events: Vec::new(),
    }
}

fn target_mismatch_error(m: TargetMatch<'_>) -> Error {
    match m {
        TargetMatch::Missing => NOT_FOUND,
        TargetMatch::Stopped | TargetMatch::Changed => STALE_TARGET,
        TargetMatch::Unverified => FILES_UNAVAILABLE,
        TargetMatch::Same(_) => unreachable!(),
    }
}

fn stopped_reason_error(reason: &str) -> Error {
    match reason {
        "shutdown" => UNAVAILABLE,
        "expired" | "source_timeout" => SOURCE_TIMEOUT,
        _ => FILES_UNAVAILABLE,
    }
}

fn stopped_gate_error(gate: &Gate) -> Error {
    gate.stop_reason()
        .map_or(FILES_UNAVAILABLE, stopped_reason_error)
}

async fn finalize_attempt(
    access: &Access,
    op: FileOpKind,
    parts: ChannelParts,
    outcome: PreCommitOutcome,
) -> PreCommitReply {
    let ChannelParts {
        attempt,
        gate,
        holder: _holder,
        proof,
        mut disarm,
        ..
    } = parts;
    // `_holder` is declared before `disarm` so on future cancellation `disarm`
    // stops `gate` first; `_holder_owner` stays alive inside the queued Owner
    // closure so `SlotHolder::drop()` cannot mark `local_closed` before Owner
    // finishes this closure.
    let gate_owner = gate.clone();
    let holder_owner = _holder.clone();
    let keep_live_until_commit = matches!(outcome, PreCommitOutcome::ProbeOk);
    let reply = access
        .call(false, move |owner| {
            let _holder_owner = holder_owner;
            let before = &gate_owner.binding;
            if owner.channels.stopping() || before.history != owner.history {
                if keep_live_until_commit {
                    gate_owner.stop(if owner.channels.stopping() {
                        "shutdown"
                    } else {
                        "cancelled"
                    });
                }
                return Ok(PreCommitReply::Error(UNAVAILABLE));
            }
            let base_event = before.event(op.action(), &attempt);
            let res = owner.transact_outcome(base_event, |owner, event| {
                if let Err(err) = owner.check_pre_commit_access(before, &proof) {
                    event.result = "denied";
                    event.reason = err.code;
                    return Ok(TransactionOutcome::Commit {
                        value: PreCommitReply::Error(err),
                        extra_events: Vec::new(),
                    });
                }
                match owner.classify_target(before) {
                    TargetMatch::Missing => {
                        event.result = "denied";
                        event.reason = NOT_FOUND.code;
                        Ok(TransactionOutcome::Commit {
                            value: PreCommitReply::Error(NOT_FOUND),
                            extra_events: Vec::new(),
                        })
                    }
                    TargetMatch::Same(current) => Ok(decide_unchanged(
                        op,
                        current,
                        &gate_owner,
                        owner.channels.stopping(),
                        outcome,
                        event,
                    )),
                    mismatch => {
                        if op.is_probe() {
                            let reason = match mismatch {
                                TargetMatch::Stopped => ProbeUnavailableReason::GuestNotRunning,
                                _ => ProbeUnavailableReason::FilesUnavailable,
                            };
                            event.result = "allowed";
                            event.reason = reason.as_str();
                            Ok(TransactionOutcome::Commit {
                                value: PreCommitReply::Probe(FileProbeResult::unavailable(reason)),
                                extra_events: Vec::new(),
                            })
                        } else {
                            let err = target_mismatch_error(mismatch);
                            event.result = "denied";
                            event.reason = err.code;
                            Ok(TransactionOutcome::Commit {
                                value: PreCommitReply::Error(err),
                                extra_events: Vec::new(),
                            })
                        }
                    }
                }
            });
            if keep_live_until_commit {
                let reason = match &res {
                    Ok(PreCommitReply::Probe(probe)) => probe.stop_reason(),
                    Ok(PreCommitReply::Error(_)) | Err(_) => {
                        if owner.channels.stopping() {
                            "shutdown"
                        } else {
                            "cancelled"
                        }
                    }
                };
                gate_owner.stop(reason);
            }
            drop(_holder_owner);
            res
        })
        .await;
    if keep_live_until_commit {
        gate.stop("cancelled");
    }
    disarm.disarm();
    match reply {
        Ok(reply) => reply,
        Err(err) => PreCommitReply::Error(err),
    }
}

fn decide_unchanged(
    op: FileOpKind,
    current: &PreparedTarget,
    gate: &Gate,
    stopping: bool,
    outcome: PreCommitOutcome,
    event: &mut Event,
) -> TransactionOutcome<PreCommitReply> {
    if op.is_probe() {
        let stop_reason = gate.stop_reason();
        if stopping || stop_reason == Some("shutdown") {
            return TransactionOutcome::Deny(UNAVAILABLE);
        }
        if matches!(outcome, PreCommitOutcome::ProbeOk) {
            if stop_reason.is_none()
                && let Some(files) = &current.guest.files
            {
                // Like `confirm_and_bind` for `list`/`read`, record `confirmed`
                // so a successful probe emits one `probe_files` row (at admission)
                // plus one `confirmed` row rather than two `probe_files (allowed, ok)`.
                event.action = "confirmed";
                event.result = "allowed";
                event.reason = "ok";
                return TransactionOutcome::Commit {
                    value: PreCommitReply::Probe(FileProbeResult::prepared(
                        current.binding_id.clone(),
                        current.guest.generation,
                        current.guest_run_id.clone(),
                        files.roots.keys().cloned(),
                    )),
                    extra_events: Vec::new(),
                };
            }
            if stop_reason == Some("cancelled") {
                return TransactionOutcome::Deny(UNAVAILABLE);
            }
        }
        let reason = ProbeUnavailableReason::FilesUnavailable;
        event.result = "allowed";
        event.reason = reason.as_str();
        return TransactionOutcome::Commit {
            value: PreCommitReply::Probe(FileProbeResult::unavailable(reason)),
            extra_events: Vec::new(),
        };
    }

    let err = match outcome {
        PreCommitOutcome::Domain(err) => err,
        PreCommitOutcome::UnexpectedHostKey | PreCommitOutcome::FilesUnavailable => {
            FILES_UNAVAILABLE
        }
        PreCommitOutcome::SourceFailed => SOURCE_FAILED,
        PreCommitOutcome::SourceTimeout => SOURCE_TIMEOUT,
        PreCommitOutcome::Stopped => stopped_gate_error(gate),
        PreCommitOutcome::ProbeOk => SOURCE_FAILED,
    };
    event.result = "denied";
    event.reason = err.code;
    TransactionOutcome::Commit {
        value: PreCommitReply::Error(err),
        extra_events: Vec::new(),
    }
}

enum TargetMatch<'a> {
    Missing,
    Stopped,
    Unverified,
    Changed,
    Same(&'a PreparedTarget),
}

impl Owner {
    fn classify_target(&self, before: &ChannelBinding) -> TargetMatch<'_> {
        let Some(record) = self.targets.get(&before.environment_id) else {
            return TargetMatch::Missing;
        };
        if record.space_id != before.space_id {
            return TargetMatch::Missing;
        }
        match &record.state {
            TargetState::Stopped => TargetMatch::Stopped,
            TargetState::Unverified(_) => TargetMatch::Unverified,
            TargetState::Prepared(current)
                if current.binding_id == before.binding_id
                    && current.guest.generation == before.generation
                    && current.guest_run_id == before.guest_run_id =>
            {
                TargetMatch::Same(current)
            }
            TargetState::Prepared(_) => TargetMatch::Changed,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_pending(
        &self,
        attempt: String,
        user: Identity,
        grant: String,
        prepared: Arc<PreparedTarget>,
        kind: ChannelKind,
        proof: Evidence,
        now: Time,
        expiry: Option<Expiry>,
        life: watch::Receiver<()>,
    ) -> PendingChannel {
        let gate = make_gate(
            ChannelBinding {
                user,
                grant,
                history: self.history.clone(),
                space_id: prepared.space_id.clone(),
                environment_id: prepared.environment_id.clone(),
                binding_id: prepared.binding_id.clone(),
                generation: prepared.guest.generation,
                guest_run_id: prepared.guest_run_id.clone(),
                kind,
            },
            now,
            expiry,
            self.clock.clone(),
            life,
            self.channels.dirty.clone(),
        );
        let holder = Arc::new(SlotHolder {
            gate: gate.clone(),
            _lock: self.directory.clone(),
        });
        let disarm = DisarmStop::armed(gate.clone());
        PendingChannel(ChannelParts {
            attempt,
            gate,
            holder,
            proof,
            target: prepared,
            disarm,
        })
    }

    fn authenticate_evidence(
        &self,
        proof: &Evidence,
        event: &mut Event,
    ) -> Result<(Identity, Option<Expiry>)> {
        match proof {
            Evidence::Request { credentials, .. } => {
                let user = self.authenticate(credentials, event, false)?;
                let expiry = match credentials {
                    Credentials::Browser {
                        session: Some(hash),
                        ..
                    } => Some(self.sessions[hash].expiry.clone()),
                    _ => None,
                };
                Ok((user, expiry))
            }
            #[cfg(test)]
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
                Ok((user, None))
            }
        }
    }

    fn verify_space_grant(
        &self,
        user: &Identity,
        space_id: &str,
        membership_id: Option<&str>,
        require_session_membership: bool,
    ) -> Result<String> {
        if !self
            .db
            .prepare_cached("SELECT 1 FROM spaces WHERE id=?")?
            .exists([space_id])?
        {
            return Err(NOT_FOUND);
        }
        let grant = user.grant(&self.db, space_id)?;
        if user.method == Method::Session {
            match membership_id {
                Some(id) if id == grant => {}
                None if !require_session_membership => {}
                _ => return Err(NOT_FOUND),
            }
        }
        Ok(grant)
    }

    fn check_pre_commit_access(&self, before: &ChannelBinding, proof: &Evidence) -> Result<()> {
        let mut scratch = Event::new("check");
        let (user, expiry) = self.authenticate_evidence(proof, &mut scratch)?;
        if expiry
            .as_ref()
            .is_some_and(|e| e.expired(self.clock.read()))
        {
            return Err(UNAUTHENTICATED);
        }
        if user != before.user {
            return Err(UNAUTHENTICATED);
        }
        let membership_id = match proof {
            Evidence::Request { membership_id, .. } => membership_id.as_deref(),
            #[cfg(test)]
            Evidence::Ssh { .. } => None,
        };
        let grant = self.verify_space_grant(&user, &before.space_id, membership_id, false)?;
        if grant != before.grant {
            return Err(NOT_FOUND);
        }
        Ok(())
    }

    fn verify_existing_binding(
        &self,
        before: &ChannelBinding,
        proof: &Evidence,
        observed_host_key: &PublicKey,
    ) -> Result<()> {
        self.check_installation()?;
        self.check_pre_commit_access(before, proof)?;
        let TargetMatch::Same(current) = self.classify_target(before) else {
            return Err(NOT_FOUND);
        };
        if observed_host_key.key_data() != current.guest.guest_host_key.key_data() {
            return Err(NOT_FOUND);
        }
        Ok(())
    }

    /// Space-first entrance for HTTP file routes (`probe`, `list`, `read`).
    ///
    /// Request validation and authorization precedence:
    /// 1. `http.rs` checks `Host`/`Origin`/`X-Envalley-Request`, credential syntax,
    ///    and ambiguous credential combinations.
    /// 2. `http.rs` checks `Content-Type`, 16 KiB body limit, and strict JSON
    ///    object/field decoding (rejecting positional arrays and explicit `null`).
    /// 3. Authenticate credentials and check session expiry.
    /// 4. Clear bearer-prefilled `event.space`/`event.grant`, then validate
    ///    method-dependent `membershipId` and field syntax independently of space/target.
    /// 5. Check space existence, user grant, and session `membershipId` match.
    /// 6. Check global (128) and file (8) channel capacity before target lookup.
    /// 7. Resolve authoritative target, verify `target.space == space`, and
    ///    admit a single-use `PendingChannel` or commit an immediate decision.
    fn admit_file(
        &mut self,
        credentials: Credentials,
        space_id: String,
        environment_id: String,
        op: FileOp,
        life: watch::Receiver<()>,
    ) -> Result<FileAdmission> {
        let action = op.action();
        let event = Event::new(action);
        let outcome = self.transact_outcome(event, |owner, event| {
            if owner.channels.stopping() {
                return Ok(TransactionOutcome::Deny(UNAVAILABLE));
            }
            // Step 3: Authenticate.
            let user = match owner.authenticate(&credentials, event, false) {
                Ok(user) => user,
                Err(err) => return Ok(TransactionOutcome::Deny(err)),
            };
            let expiry = match &credentials {
                Credentials::Browser {
                    session: Some(hash),
                    ..
                } => Some(owner.sessions[hash].expiry.clone()),
                _ => None,
            };
            let now = owner.clock.read();
            if expiry.as_ref().is_some_and(|e| e.expired(now)) {
                return Ok(TransactionOutcome::Deny(UNAUTHENTICATED));
            }

            // Start of Step 4: clear bearer-prefilled space/grant BEFORE any form
            // check or space query so denials never attribute the token's own scope.
            event.space = None;
            event.grant = None;

            // Step 4: Method-dependent membershipId and request field syntax,
            // strictly independent of space or target existence.
            let membership_id = op.membership_id().map(str::to_owned);
            match (user.method, membership_id.as_deref()) {
                (Method::Session, Some(id)) if security::valid_id(id) => {}
                (Method::Personal | Method::Automation, None) => {}
                _ => return Ok(TransactionOutcome::Deny(BAD_REQUEST)),
            }
            if let Some((binding, root_id, path_b64, allow_empty)) = match &op {
                FileOp::Probe { .. } => None,
                FileOp::List {
                    binding,
                    root_id,
                    path_b64,
                    ..
                } => Some((binding, root_id, path_b64, true)),
                FileOp::Read {
                    binding,
                    root_id,
                    path_b64,
                    ..
                } => Some((binding, root_id, path_b64, false)),
            } && (!security::valid_id(&binding.binding_id)
                || !targets::valid_generation(binding.generation)
                || !targets::valid_guest_run_id(&binding.guest_run_id)
                || !targets::valid_root_id(root_id)
                || !targets::valid_path_b64(path_b64, allow_empty))
            {
                return Ok(TransactionOutcome::Deny(BAD_REQUEST));
            }

            // Step 5: Verify space existence, then user grant and session membershipId.
            if !owner
                .db
                .prepare_cached("SELECT 1 FROM spaces WHERE id=?")?
                .exists([&space_id])?
            {
                return Ok(TransactionOutcome::Deny(NOT_FOUND));
            }
            event.space = Some(space_id.clone());
            let grant = match user.grant(&owner.db, &space_id) {
                Ok(g) => g,
                Err(err) => return Ok(TransactionOutcome::Deny(err)),
            };
            if user.method == Method::Session && membership_id.as_deref() != Some(grant.as_str()) {
                event.grant = None;
                return Ok(TransactionOutcome::Deny(NOT_FOUND));
            }
            event.grant = Some(grant.clone());

            // Step 6: Check global (128) and file (8) capacity BEFORE target lookup.
            if !owner.channels.has_capacity(ChannelKind::File) {
                return Ok(TransactionOutcome::Deny(UNAVAILABLE));
            }

            // Step 7: Authoritative target lookup and target.space == space check
            // (borrow without cloning until an actual pending channel is admitted).
            let Some(record) = owner.targets.get(&environment_id) else {
                event.grant = None;
                return Ok(TransactionOutcome::Deny(NOT_FOUND));
            };
            if record.space_id != space_id {
                event.locate(&record.space_id, &record.environment_id);
                return Ok(TransactionOutcome::Deny(NOT_FOUND));
            }
            event.locate(&record.space_id, &record.environment_id);
            event.grant = Some(grant.clone());

            let admit_prepared =
                |owner: &Owner, event: &mut Event, prepared: &Arc<PreparedTarget>| {
                    let attempt = id();
                    event.attempt = Some(attempt.clone());
                    let mut pending_event = event.clone();
                    pending_event.action = "pending";
                    let pending = owner.make_pending(
                        attempt,
                        user,
                        grant,
                        Arc::clone(prepared),
                        ChannelKind::File,
                        Evidence::Request {
                            credentials,
                            membership_id,
                        },
                        now,
                        expiry,
                        life,
                    );
                    Ok(TransactionOutcome::Commit {
                        value: FileAdmission::Pending(Box::new(pending)),
                        extra_events: vec![pending_event],
                    })
                };

            match (&op, &record.state) {
                (FileOp::Probe { .. }, TargetState::Stopped) => {
                    let reason = ProbeUnavailableReason::GuestNotRunning;
                    event.result = "allowed";
                    event.reason = reason.as_str();
                    Ok(TransactionOutcome::Commit {
                        value: FileAdmission::ImmediateProbe(FileProbeResult::unavailable(reason)),
                        extra_events: Vec::new(),
                    })
                }
                (FileOp::Probe { .. }, TargetState::Unverified(_)) => {
                    let reason = ProbeUnavailableReason::FilesUnavailable;
                    event.result = "allowed";
                    event.reason = reason.as_str();
                    Ok(TransactionOutcome::Commit {
                        value: FileAdmission::ImmediateProbe(FileProbeResult::unavailable(reason)),
                        extra_events: Vec::new(),
                    })
                }
                (FileOp::Probe { .. }, TargetState::Prepared(prepared)) => {
                    event.subject = Some(prepared.binding_id.clone());
                    if prepared.guest.files.is_none() {
                        let reason = ProbeUnavailableReason::FilesUnavailable;
                        event.result = "allowed";
                        event.reason = reason.as_str();
                        return Ok(TransactionOutcome::Commit {
                            value: FileAdmission::ImmediateProbe(FileProbeResult::unavailable(
                                reason,
                            )),
                            extra_events: Vec::new(),
                        });
                    }
                    admit_prepared(owner, event, prepared)
                }
                (FileOp::List { .. } | FileOp::Read { .. }, TargetState::Stopped) => {
                    event.result = "denied";
                    event.reason = STALE_TARGET.code;
                    Ok(TransactionOutcome::Commit {
                        value: FileAdmission::Error(STALE_TARGET),
                        extra_events: Vec::new(),
                    })
                }
                (FileOp::List { .. } | FileOp::Read { .. }, TargetState::Unverified(_)) => {
                    event.result = "denied";
                    event.reason = FILES_UNAVAILABLE.code;
                    Ok(TransactionOutcome::Commit {
                        value: FileAdmission::Error(FILES_UNAVAILABLE),
                        extra_events: Vec::new(),
                    })
                }
                (
                    FileOp::List {
                        binding, root_id, ..
                    }
                    | FileOp::Read {
                        binding, root_id, ..
                    },
                    TargetState::Prepared(prepared),
                ) => {
                    event.subject = Some(prepared.binding_id.clone());
                    if binding.binding_id != prepared.binding_id
                        || binding.generation != prepared.guest.generation
                        || binding.guest_run_id != prepared.guest_run_id
                    {
                        event.result = "denied";
                        event.reason = STALE_TARGET.code;
                        return Ok(TransactionOutcome::Commit {
                            value: FileAdmission::Error(STALE_TARGET),
                            extra_events: Vec::new(),
                        });
                    }
                    let Some(files) = &prepared.guest.files else {
                        event.result = "denied";
                        event.reason = FILES_UNAVAILABLE.code;
                        return Ok(TransactionOutcome::Commit {
                            value: FileAdmission::Error(FILES_UNAVAILABLE),
                            extra_events: Vec::new(),
                        });
                    };
                    if !files.roots.contains_key(root_id) {
                        event.result = "denied";
                        event.reason = NOT_FOUND.code;
                        return Ok(TransactionOutcome::Commit {
                            value: FileAdmission::Error(NOT_FOUND),
                            extra_events: Vec::new(),
                        });
                    }
                    admit_prepared(owner, event, prepared)
                }
            }
        })?;
        if let FileAdmission::Pending(ref pending) = outcome {
            self.channels
                .admit(pending.0.attempt.clone(), pending.0.gate.clone());
        }
        Ok(outcome)
    }

    /// Binding-addressed channel admission for test coverage of binding-routed
    /// SSH/stream channels (kept under `#[cfg(test)]` until the incoming SSH
    /// gateway consumes it).
    #[cfg(test)]
    fn admit_by_binding(
        &mut self,
        proof: Evidence,
        binding_id: String,
        kind: ChannelKind,
        life: watch::Receiver<()>,
    ) -> Result<PendingChannel> {
        let attempt = id();
        let mut event = Event::new("pending");
        event.attempt = Some(attempt.clone());
        let pending = self.transact_outcome(event, |owner, event| {
            if owner.channels.stopping() {
                return Ok(TransactionOutcome::Deny(UNAVAILABLE));
            }
            let (user, expiry) = match owner.authenticate_evidence(&proof, event) {
                Ok(pair) => pair,
                Err(err) => return Ok(TransactionOutcome::Deny(err)),
            };
            let now = owner.clock.read();
            if expiry.as_ref().is_some_and(|e| e.expired(now)) {
                return Ok(TransactionOutcome::Deny(UNAUTHENTICATED));
            }
            event.space = None;
            event.grant = None;

            let Some(prepared) = owner.targets.by_binding(&binding_id).cloned() else {
                return Ok(TransactionOutcome::Deny(NOT_FOUND));
            };
            event.locate(&prepared.space_id, &prepared.environment_id);
            event.subject = Some(prepared.binding_id.clone());

            let membership_id = match &proof {
                Evidence::Request { membership_id, .. } => membership_id.as_deref(),
                Evidence::Ssh { .. } => None,
            };
            let grant =
                match owner.verify_space_grant(&user, &prepared.space_id, membership_id, true) {
                    Ok(g) => g,
                    Err(err) => return Ok(TransactionOutcome::Deny(err)),
                };
            event.grant = Some(grant.clone());

            if !owner.channels.has_capacity(kind) {
                return Ok(TransactionOutcome::Deny(UNAVAILABLE));
            }

            Ok(TransactionOutcome::Commit {
                value: owner.make_pending(
                    attempt.clone(),
                    user,
                    grant,
                    prepared,
                    kind,
                    proof,
                    now,
                    expiry,
                    life,
                ),
                extra_events: Vec::new(),
            })
        })?;
        self.channels
            .admit(pending.0.attempt.clone(), pending.0.gate.clone());
        Ok(pending)
    }

    /// Space-first channel admission for non-file stream tests using the
    /// in-memory target directory.
    #[cfg(test)]
    fn admit_stream_in_space(
        &mut self,
        proof: Evidence,
        space_id: String,
        environment_id: String,
        life: watch::Receiver<()>,
    ) -> Result<PendingChannel> {
        let attempt = id();
        let mut event = Event::new("pending");
        event.attempt = Some(attempt.clone());
        let pending = self.transact_outcome(event, |owner, event| {
            if owner.channels.stopping() {
                return Ok(TransactionOutcome::Deny(UNAVAILABLE));
            }
            let (user, expiry) = match owner.authenticate_evidence(&proof, event) {
                Ok(pair) => pair,
                Err(err) => return Ok(TransactionOutcome::Deny(err)),
            };
            let now = owner.clock.read();
            if expiry.as_ref().is_some_and(|e| e.expired(now)) {
                return Ok(TransactionOutcome::Deny(UNAUTHENTICATED));
            }
            event.space = None;
            event.grant = None;

            let membership_id = match &proof {
                Evidence::Request { membership_id, .. } => membership_id.as_deref(),
                Evidence::Ssh { .. } => None,
            };
            if !owner
                .db
                .prepare_cached("SELECT 1 FROM spaces WHERE id=?")?
                .exists([&space_id])?
            {
                return Ok(TransactionOutcome::Deny(NOT_FOUND));
            }
            event.space = Some(space_id.clone());
            let grant = match owner.verify_space_grant(&user, &space_id, membership_id, false) {
                Ok(g) => g,
                Err(err) => return Ok(TransactionOutcome::Deny(err)),
            };
            event.grant = Some(grant.clone());

            if !owner.channels.has_capacity(ChannelKind::Stream) {
                return Ok(TransactionOutcome::Deny(UNAVAILABLE));
            }

            let Some(record) = owner.targets.get(&environment_id) else {
                event.grant = None;
                return Ok(TransactionOutcome::Deny(NOT_FOUND));
            };
            if record.space_id != space_id {
                event.locate(&record.space_id, &record.environment_id);
                return Ok(TransactionOutcome::Deny(NOT_FOUND));
            }
            event.locate(&record.space_id, &record.environment_id);
            event.grant = Some(grant.clone());

            let TargetState::Prepared(prepared) = &record.state else {
                return Ok(TransactionOutcome::Deny(NOT_FOUND));
            };
            let prepared = Arc::clone(prepared);
            event.subject = Some(prepared.binding_id.clone());

            Ok(TransactionOutcome::Commit {
                value: owner.make_pending(
                    attempt.clone(),
                    user,
                    grant,
                    prepared,
                    ChannelKind::Stream,
                    proof,
                    now,
                    expiry,
                    life,
                ),
                extra_events: Vec::new(),
            })
        })?;
        self.channels
            .admit(pending.0.attempt.clone(), pending.0.gate.clone());
        Ok(pending)
    }
}

fn make_gate(
    binding: ChannelBinding,
    now: Time,
    expiry: Option<Expiry>,
    clock: Clock,
    owner: watch::Receiver<()>,
    registry_dirty: Arc<AtomicBool>,
) -> Arc<Gate> {
    let attempt_until =
        (binding.kind == ChannelKind::File).then_some(now.boot + MAX_ATTEMPT_LIFETIME);
    Arc::new(Gate {
        binding,
        state: Mutex::new(GateState {
            phase: Phase::Pending,
            stop_emitted: false,
            local_closed: false,
            wakers: Vec::new(),
            conn_abort: None,
        }),
        open_until: now.boot + OPEN_TIMEOUT,
        attempt_until,
        expiry,
        clock,
        owner,
        worker: thread::current(),
        stopped: watch::channel(false).0,
        registry_dirty,
    })
}

impl Access {
    pub(crate) async fn admit_file(
        &self,
        credentials: Credentials,
        space_id: String,
        environment_id: String,
        op: FileOp,
    ) -> Result<FileAdmission> {
        let life = self.stopped.clone();
        self.call(false, move |owner| {
            owner.admit_file(credentials, space_id, environment_id, op, life)
        })
        .await
    }

    #[cfg(test)]
    pub(crate) async fn pending_in_space(
        &self,
        proof: Evidence,
        space_id: String,
        environment_id: String,
    ) -> Result<PendingChannel> {
        let life = self.stopped.clone();
        let pending = self
            .call(false, move |owner| {
                owner.admit_stream_in_space(proof, space_id, environment_id, life)
            })
            .await?;
        pending.0.gate.check_opening()?;
        Ok(pending)
    }

    #[cfg(test)]
    pub(crate) async fn pending_by_binding(
        &self,
        proof: Evidence,
        binding_id: String,
        kind: ChannelKind,
    ) -> Result<PendingChannel> {
        let life = self.stopped.clone();
        let pending = self
            .call(false, move |owner| {
                owner.admit_by_binding(proof, binding_id, kind, life)
            })
            .await?;
        pending.0.gate.check_opening()?;
        Ok(pending)
    }
}

#[cfg(test)]
mod reason_tests {
    use super::*;

    #[test]
    fn all_contract_errors_and_stop_reasons_are_valid_audit_reasons() {
        let errors = [
            BAD_REQUEST,
            AMBIGUOUS,
            INVALID_LINK,
            UNAUTHENTICATED,
            INVALID_CREDENTIALS,
            FORBIDDEN,
            STALE_SESSION,
            PATH_FORBIDDEN,
            NOT_FOUND,
            PATH_NOT_FOUND,
            CONFLICT,
            SESSION_ACTIVE,
            STALE_TARGET,
            SOURCE_CHANGED,
            UNSUPPORTED_PATH,
            DIRECTORY_TOO_LARGE,
            SOURCE_FAILED,
            UNAVAILABLE,
            FILES_UNAVAILABLE,
            SOURCE_TIMEOUT,
            Error::limited(1),
        ];
        for err in errors {
            assert!(
                crate::audit::is_known_reason(err.code),
                "contract error code {:?} missing from audit::REASONS",
                err.code
            );
        }
        for outcome in [
            PreCommitOutcome::ProbeOk,
            PreCommitOutcome::Domain(PATH_NOT_FOUND),
            PreCommitOutcome::UnexpectedHostKey,
            PreCommitOutcome::FilesUnavailable,
            PreCommitOutcome::SourceFailed,
            PreCommitOutcome::SourceTimeout,
            PreCommitOutcome::Stopped,
        ] {
            let reason = stop_reason_for(outcome);
            assert!(
                crate::audit::is_known_reason(reason),
                "stop_reason_for returned unknown reason {reason:?}"
            );
        }
        for reason in [
            ProbeUnavailableReason::FilesUnavailable.as_str(),
            ProbeUnavailableReason::GuestNotRunning.as_str(),
            "completed",
            "disconnected",
            "shutdown",
            "revoked",
            "expired",
            "cancelled",
            "target_changed",
        ] {
            assert!(
                crate::audit::is_known_reason(reason),
                "lifecycle reason {reason:?} missing from audit::REASONS"
            );
        }
    }
}
