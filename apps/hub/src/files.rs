//! Verified single-use SSH file operations (`probe`, `list`, `read`) with
//! streaming list validation, tail-held file completion, and bounded memory.
use std::{
    borrow::Cow,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::{Body, Bytes},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use russh::{
    Channel, ChannelId, ChannelMsg, Disconnect, Preferred,
    client::{self, AuthResult, Config, Handle, Handler, Msg, Session},
    keys::{Algorithm, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate},
};
use serde::Deserialize;
use tokio::{
    net::TcpStream,
    sync::{mpsc, watch},
    time::{Instant, Sleep, sleep_until},
};

use crate::{
    access::{
        Access,
        channels::{
            ActivateFailure, ActiveChannel, FileAdmission, FileOp, FileOpKind, Gate,
            PendingChannel, PreCommitOutcome, PreCommitReply, SlotHolder,
        },
        contract::*,
    },
    server::{BindError, BoundConn, ConnGate},
    targets,
};

const READER_EXEC: &[u8] = b"/usr/libexec/envalley-reader";
const MAX_CONTROL_FRAME: usize = 16 * 1024;
const MAX_LIST_ENTRIES: usize = 4096;
const MAX_LIST_JSON_BYTES: usize = 1024 * 1024;
const MAX_LIST_ITEM_BYTES: usize = 1024;
const TAIL_HOLD_BYTES: u64 = 65_536;
const CHUNK_BYTES: usize = 65_536;
const FAST_SEND_MIN_BYTES: usize = 16 * 1024;
const LIST_YIELD_SLICE: usize = 32 * 1024;
const READ_QUEUE_CHUNKS: usize = 4;

const SSH_OPEN_TIMEOUT: Duration = Duration::from_secs(30);
const SSH_PROGRESS_TIMEOUT: Duration = Duration::from_secs(30);
const PRE_COMMIT_DEADLINE: Duration = Duration::from_secs(70);
const DISCONNECT_TIMEOUT: Duration = Duration::from_millis(250);

const SSH_WINDOW_SIZE: u32 = 256 * 1024;
const SSH_MAX_PACKET_SIZE: u32 = 32 * 1024;
const SSH_CHANNEL_BUFFER_SIZE: usize = 8;

pub(crate) enum FileResponse {
    Probe(FileProbeResult),
    Stream(Response),
}

async fn disconnect_bounded(handle: Handle<FileSshHandler>) {
    let _ = tokio::time::timeout(
        DISCONNECT_TIMEOUT,
        handle.disconnect(Disconnect::ByApplication, "", ""),
    )
    .await;
}

pub(crate) async fn execute(
    access: &Access,
    credentials: Credentials,
    space_id: String,
    environment_id: String,
    op: FileOp,
    conn_gate: ConnGate,
    request_received_at: Instant,
) -> std::result::Result<FileResponse, Error> {
    let op_kind = op.kind();
    let pre_commit_deadline = request_received_at + PRE_COMMIT_DEADLINE;

    // Wait for owner admission within the 70s pre-commit budget. A timeout
    // waiting on the Owner queue before registration returns 503 unavailable.
    let admission = match tokio::time::timeout_at(
        pre_commit_deadline,
        access.admit_file(credentials, space_id, environment_id, op.clone()),
    )
    .await
    {
        Ok(Ok(admission)) => admission,
        Ok(Err(err)) => return Err(err),
        Err(_) => return Err(UNAVAILABLE),
    };

    let pending = match admission {
        FileAdmission::ImmediateProbe(reply) => return Ok(FileResponse::Probe(reply)),
        FileAdmission::Error(err) => return Err(err),
        FileAdmission::Pending(pending) => *pending,
    };

    let open_deadline = pre_commit_deadline.min(Instant::now() + SSH_OPEN_TIMEOUT);
    let (handle, observed_key, wire) = match connect_and_auth(&pending, access, open_deadline).await
    {
        Ok(triple) => triple,
        Err(outcome) => {
            return map_pre_commit(
                pending
                    .finalize_before_commit(access, op_kind, outcome)
                    .await,
            );
        }
    };

    // Re-check and activate the pending ticket atomically inside Owner before
    // opening any SSH session channel.
    let active = match pending
        .activate_until(access, observed_key, Some(open_deadline))
        .await
    {
        Ok(active) => active,
        Err(err) => match *err {
            (pending, ActivateFailure::Unavailable) => {
                disconnect_bounded(handle).await;
                pending.stop_and_drop("cancelled");
                return Err(UNAVAILABLE);
            }
            (pending, ActivateFailure::Stopped(outcome)) => {
                disconnect_bounded(handle).await;
                return map_pre_commit(
                    pending
                        .finalize_before_commit(access, op_kind, outcome)
                        .await,
                );
            }
        },
    };

    run_active(
        access,
        active,
        handle,
        wire,
        op,
        conn_gate,
        request_received_at,
        pre_commit_deadline,
    )
    .await
}

fn map_pre_commit(reply: PreCommitReply) -> std::result::Result<FileResponse, Error> {
    match reply {
        PreCommitReply::Probe(result) => Ok(FileResponse::Probe(result)),
        PreCommitReply::Error(err) => Err(err),
    }
}

#[derive(Default)]
struct SshWireFlags {
    saw_eof: AtomicBool,
    fault: AtomicBool,
}

impl SshWireFlags {
    fn has_fault(&self) -> bool {
        self.fault.load(Ordering::Acquire)
    }
}

struct FileSshHandler {
    expected_key: PublicKey,
    observed_key: Arc<Mutex<Option<PublicKey>>>,
    key_mismatch: Arc<AtomicBool>,
    wire: Arc<SshWireFlags>,
}

impl FileSshHandler {
    fn accept_rekey(
        &self,
        presented: &PublicKeyOrCertificate,
        previous: &PublicKeyOrCertificate,
    ) -> bool {
        let unchanged = presented == previous;
        let matches_expected = matches!(
            presented,
            PublicKeyOrCertificate::PublicKey { key, .. }
                if key.algorithm() == Algorithm::Ed25519
                    && key.key_data() == self.expected_key.key_data()
        );
        if unchanged && matches_expected {
            true
        } else {
            self.key_mismatch.store(true, Ordering::Release);
            false
        }
    }

    fn on_eof(&self) {
        self.wire.saw_eof.store(true, Ordering::Release);
    }

    fn on_data(&self) -> std::result::Result<(), russh::Error> {
        if self.wire.saw_eof.load(Ordering::Acquire) {
            self.wire.fault.store(true, Ordering::Release);
            return Err(russh::Error::Disconnect);
        }
        Ok(())
    }

    fn on_extended_data(&self, data: &[u8]) -> std::result::Result<(), russh::Error> {
        if self.wire.saw_eof.load(Ordering::Acquire) || !data.is_empty() {
            self.wire.fault.store(true, Ordering::Release);
            return Err(russh::Error::Disconnect);
        }
        Ok(())
    }

    fn on_exit_signal(&self) -> std::result::Result<(), russh::Error> {
        self.wire.fault.store(true, Ordering::Release);
        Err(russh::Error::Disconnect)
    }
}

impl Handler for FileSshHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. }
                if key.algorithm() == Algorithm::Ed25519
                    && key.key_data() == self.expected_key.key_data() =>
            {
                *self.observed_key.lock().unwrap() = Some(key.clone());
                Ok(true)
            }
            _ => {
                self.key_mismatch.store(true, Ordering::Release);
                Ok(false)
            }
        }
    }

    async fn check_server_key_rekey(
        &mut self,
        server_key: russh::client::RekeyServerKey<'_>,
    ) -> std::result::Result<bool, Self::Error> {
        Ok(self.accept_rekey(server_key.presented, server_key.previous))
    }

    async fn channel_eof(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.on_eof();
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        _data: &[u8],
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.on_data()
    }

    /// Terminate the SSH session on the very first non-empty stderr packet (or any
    /// post-EOF extended_data packet) to prevent `russh` `QueueSender` stretch-deque
    /// amplification across alternating 1-byte stdout/stderr packets.
    async fn extended_data(
        &mut self,
        _channel: ChannelId,
        _ext: u32,
        data: &[u8],
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.on_extended_data(data)
    }

    /// Terminate the SSH session on the very first `exit-signal` request so variable-length
    /// `error_message`/`lang_tag`/`Sig::Custom` strings cannot accumulate in `QueueSender`.
    async fn exit_signal(
        &mut self,
        _channel: ChannelId,
        _signal_name: russh::Sig,
        _core_dumped: bool,
        _error_message: &str,
        _lang_tag: &str,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.on_exit_signal()
    }
}

fn pinned_ssh_config() -> Arc<Config> {
    static CONFIG: std::sync::OnceLock<Arc<Config>> = std::sync::OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        let mut preferred = Preferred::DEFAULT;
        preferred.kex = Cow::Borrowed(&[
            russh::kex::CURVE25519,
            russh::kex::CURVE25519_PRE_RFC_8731,
            russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
            russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        ]);
        preferred.key = Cow::Borrowed(&[Algorithm::Ed25519]);
        preferred.host_key_certificates = Cow::Borrowed(&[]);
        preferred.cipher =
            Cow::Borrowed(&[russh::cipher::CHACHA20_POLY1305, russh::cipher::AES_256_GCM]);
        preferred.mac = Cow::Borrowed(&[russh::mac::HMAC_SHA512_ETM, russh::mac::HMAC_SHA256_ETM]);
        preferred.compression = Cow::Borrowed(&[russh::compression::NONE]);

        let mut config = Config::default();
        config.window_size = SSH_WINDOW_SIZE;
        config.maximum_packet_size = SSH_MAX_PACKET_SIZE;
        config.channel_buffer_size = SSH_CHANNEL_BUFFER_SIZE;
        config.max_channels = 1;
        config.preferred = preferred;
        config.inactivity_timeout = None;
        config.keepalive_interval = None;
        config.nodelay = true;
        Arc::new(config)
    }))
}

async fn connect_and_auth(
    pending: &PendingChannel,
    access: &Access,
    deadline: Instant,
) -> std::result::Result<(Handle<FileSshHandler>, PublicKey, Arc<SshWireFlags>), PreCommitOutcome> {
    if pending.is_stopped() {
        return Err(PreCommitOutcome::Stopped);
    }
    let address = pending.target().guest.address;
    let tcp = tokio::select! {
        biased;
        _ = pending.stopped() => return Err(PreCommitOutcome::Stopped),
        _ = sleep_until(deadline) => return Err(PreCommitOutcome::SourceTimeout),
        connected = TcpStream::connect(address) => {
            connected.map_err(|_| PreCommitOutcome::FilesUnavailable)?
        }
    };
    let _ = tcp.set_nodelay(true);

    let gated = pending
        .wrap_ssh(tcp, &access.tasks)
        .ok_or(PreCommitOutcome::Stopped)?;

    let observed_key = Arc::new(Mutex::new(None));
    let key_mismatch = Arc::new(AtomicBool::new(false));
    let wire = Arc::new(SshWireFlags::default());
    let handler = FileSshHandler {
        expected_key: pending.target().guest.guest_host_key.clone(),
        observed_key: observed_key.clone(),
        key_mismatch: key_mismatch.clone(),
        wire: wire.clone(),
    };

    let mut handle = tokio::select! {
        biased;
        _ = pending.stopped() => return Err(PreCommitOutcome::Stopped),
        _ = sleep_until(deadline) => return Err(PreCommitOutcome::SourceTimeout),
        res = client::connect_stream(pinned_ssh_config(), gated, handler) => match res {
            Ok(handle) => handle,
            Err(_) => {
                if key_mismatch.load(Ordering::Acquire) {
                    return Err(PreCommitOutcome::UnexpectedHostKey);
                }
                if pending.is_stopped() {
                    return Err(PreCommitOutcome::Stopped);
                }
                return Err(PreCommitOutcome::FilesUnavailable);
            }
        }
    };

    if key_mismatch.load(Ordering::Acquire) {
        disconnect_bounded(handle).await;
        return Err(PreCommitOutcome::UnexpectedHostKey);
    }
    let Some(verified_key) = observed_key.lock().unwrap().clone() else {
        disconnect_bounded(handle).await;
        return Err(PreCommitOutcome::UnexpectedHostKey);
    };

    let key_with_alg = PrivateKeyWithHashAlg::new(pending.target().guest.service_key.clone(), None);
    let auth = tokio::select! {
        biased;
        _ = pending.stopped() => {
            disconnect_bounded(handle).await;
            return Err(PreCommitOutcome::Stopped);
        }
        _ = sleep_until(deadline) => {
            disconnect_bounded(handle).await;
            return Err(PreCommitOutcome::SourceTimeout);
        }
        res = handle.authenticate_publickey(&pending.target().guest.os_user, key_with_alg) => res,
    };

    match auth {
        Ok(AuthResult::Success) => Ok((handle, verified_key, wire)),
        _ => {
            disconnect_bounded(handle).await;
            if key_mismatch.load(Ordering::Acquire) {
                Err(PreCommitOutcome::UnexpectedHostKey)
            } else if pending.is_stopped() {
                Err(PreCommitOutcome::Stopped)
            } else {
                Err(PreCommitOutcome::FilesUnavailable)
            }
        }
    }
}

#[derive(Clone, Copy)]
enum StepBudget<'a> {
    Fixed(Instant),
    Streamed(&'a BoundConn),
}

impl StepBudget<'_> {
    fn effective_deadline(self, step_deadline: Instant) -> Instant {
        match self {
            Self::Fixed(outer) => outer.min(step_deadline),
            Self::Streamed(bound) => bound.next_cumulative_deadline().min(step_deadline),
        }
    }
}

struct ReaderChannel {
    channel: Channel<Msg>,
    wire: Arc<SshWireFlags>,
    stopped_rx: watch::Receiver<bool>,
    sleep: Pin<Box<Sleep>>,
    buf: Vec<u8>,
    pos: usize,
    exec_ok: bool,
    saw_eof: bool,
    exit_status: Option<u32>,
    saw_server_close: bool,
    fault: bool,
}

enum ChannelStepError {
    Stopped,
    Timeout,
    Protocol,
}

impl ReaderChannel {
    fn new(
        channel: Channel<Msg>,
        wire: Arc<SshWireFlags>,
        stopped_rx: watch::Receiver<bool>,
    ) -> Self {
        Self {
            channel,
            wire,
            stopped_rx,
            sleep: Box::pin(sleep_until(Instant::now())),
            buf: Vec::new(),
            pos: 0,
            exec_ok: false,
            saw_eof: false,
            exit_status: None,
            saw_server_close: false,
            fault: false,
        }
    }

    fn has_fatal_fault(&self) -> bool {
        self.fault || self.wire.has_fault() || self.exit_status.is_some_and(|code| code != 0)
    }

    fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 16 * 1024 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    /// Receive the next SSH channel message with zero timer-wheel / `watch` churn
    /// on the ready fast path while preserving biased stop and timeout priority.
    async fn next_msg(
        &mut self,
        gate: &Gate,
        budget: StepBudget<'_>,
        step_deadline: Instant,
    ) -> std::result::Result<Option<ChannelMsg>, ChannelStepError> {
        loop {
            if *self.stopped_rx.borrow() || gate.is_stopped() {
                return Err(ChannelStepError::Stopped);
            }
            let mut deadline = budget.effective_deadline(step_deadline);
            if Instant::now() >= deadline {
                return Err(ChannelStepError::Timeout);
            }

            let channel = &mut self.channel;
            let stopped_rx = &mut self.stopped_rx;
            let sleep = &mut self.sleep;

            // Fast path: if `channel.wait()` is already ready, return immediately
            // without touching the Tokio timer wheel or registering a watch waker.
            let wait_fut = channel.wait();
            tokio::pin!(wait_fut);
            let fast = std::future::poll_fn(|cx| match wait_fut.as_mut().poll(cx) {
                Poll::Ready(msg) => Poll::Ready(Some(msg)),
                Poll::Pending => Poll::Ready(None),
            })
            .await;

            if let Some(msg) = fast {
                return match msg {
                    Some(msg) => Ok(Some(msg)),
                    None if gate.is_stopped() => Err(ChannelStepError::Stopped),
                    None => Ok(None),
                };
            }

            // Slow path: channel buffer is empty; park using our reusable `Sleep`
            // and persistent `stopped_rx` (zero heap allocs, zero subscribe churn).
            sleep.as_mut().reset(deadline);
            let out = tokio::select! {
                biased;
                _ = async { let _ = stopped_rx.wait_for(|&stopped| stopped).await; } => None,
                _ = sleep.as_mut() => Some(None),
                msg = &mut wait_fut => Some(Some(msg)),
            };

            match out {
                None => return Err(ChannelStepError::Stopped),
                Some(Some(Some(msg))) => return Ok(Some(msg)),
                Some(Some(None)) => {
                    if gate.is_stopped() {
                        return Err(ChannelStepError::Stopped);
                    }
                    return Ok(None);
                }
                Some(None) => {
                    // Re-read live cumulative deadline in case HTTP write progress
                    // advanced `BoundConn.last_write_ms` while waiting on SSH.
                    deadline = budget.effective_deadline(step_deadline);
                    if Instant::now() >= deadline {
                        return Err(ChannelStepError::Timeout);
                    }
                }
            }
        }
    }

    fn process_control(&mut self, msg: ChannelMsg) -> Option<Bytes> {
        match msg {
            ChannelMsg::Data { data } => {
                if self.saw_eof {
                    self.fault = true;
                    return None;
                }
                if !data.is_empty() {
                    return Some(data);
                }
                None
            }
            ChannelMsg::ExtendedData { data, .. } => {
                if self.saw_eof || !data.is_empty() {
                    self.fault = true;
                }
                None
            }
            ChannelMsg::Success => {
                self.exec_ok = true;
                None
            }
            ChannelMsg::Failure | ChannelMsg::ExitSignal { .. } => {
                self.fault = true;
                None
            }
            ChannelMsg::Eof => {
                if self.saw_eof {
                    self.fault = true;
                }
                self.saw_eof = true;
                None
            }
            ChannelMsg::ExitStatus { exit_status } => {
                if self.exit_status.replace(exit_status).is_some() {
                    self.fault = true;
                }
                None
            }
            ChannelMsg::Close => {
                self.saw_server_close = true;
                None
            }
            ChannelMsg::WindowAdjusted { .. } | ChannelMsg::XonXoff { .. } => None,
            _ => None,
        }
    }

    async fn read_exact_bytes(
        &mut self,
        want: usize,
        gate: &Gate,
        outer_deadline: Instant,
        reject_early_exit: bool,
    ) -> std::result::Result<Vec<u8>, ChannelStepError> {
        let mut out = Vec::with_capacity(want.min(MAX_CONTROL_FRAME));
        let mut step_deadline = Instant::now() + SSH_PROGRESS_TIMEOUT;
        while out.len() < want {
            if self.has_fatal_fault() || (reject_early_exit && self.exit_status.is_some()) {
                return Err(ChannelStepError::Protocol);
            }
            if !self.buffered().is_empty() {
                let take = (want - out.len()).min(self.buffered().len());
                out.extend_from_slice(&self.buffered()[..take]);
                self.consume(take);
                step_deadline = Instant::now() + SSH_PROGRESS_TIMEOUT;
                continue;
            }
            match self
                .next_msg(gate, StepBudget::Fixed(outer_deadline), step_deadline)
                .await?
            {
                Some(msg) => {
                    if let Some(chunk) = self.process_control(msg) {
                        self.buf.extend_from_slice(&chunk);
                    }
                    if self.has_fatal_fault()
                        || (reject_early_exit && self.exit_status.is_some())
                        || ((self.saw_eof || self.saw_server_close) && self.buffered().is_empty())
                    {
                        return Err(ChannelStepError::Protocol);
                    }
                }
                None => return Err(ChannelStepError::Protocol),
            }
        }
        Ok(out)
    }

    async fn read_frame(
        &mut self,
        gate: &Gate,
        outer_deadline: Instant,
        reject_early_exit: bool,
    ) -> std::result::Result<Vec<u8>, ChannelStepError> {
        let header = self
            .read_exact_bytes(4, gate, outer_deadline, reject_early_exit)
            .await?;
        let len = u32::from_be_bytes(header.try_into().unwrap()) as usize;
        if len == 0 || len > MAX_CONTROL_FRAME {
            return Err(ChannelStepError::Protocol);
        }
        self.read_exact_bytes(len, gate, outer_deadline, reject_early_exit)
            .await
    }

    fn take_buffered_zero_copy(&mut self) -> Option<Bytes> {
        if self.buffered().is_empty() {
            // Release any residual frame-buffer capacity before entering streamed reads.
            if self.buf.capacity() > 0 {
                self.buf = Vec::new();
                self.pos = 0;
            }
            return None;
        }
        let pos = self.pos;
        self.pos = 0;
        let buf = std::mem::take(&mut self.buf);
        Some(Bytes::from(buf).slice(pos..))
    }

    async fn read_data_chunk(
        &mut self,
        gate: &Gate,
        budget: StepBudget<'_>,
    ) -> std::result::Result<Option<Bytes>, ChannelStepError> {
        if self.has_fatal_fault() {
            return Err(ChannelStepError::Protocol);
        }
        if let Some(chunk) = self.take_buffered_zero_copy() {
            return Ok(Some(chunk));
        }
        let step_deadline = Instant::now() + SSH_PROGRESS_TIMEOUT;
        loop {
            if self.has_fatal_fault() {
                return Err(ChannelStepError::Protocol);
            }
            match self.next_msg(gate, budget, step_deadline).await? {
                Some(msg) => {
                    if let Some(chunk) = self.process_control(msg) {
                        return Ok(Some(chunk));
                    }
                    if self.has_fatal_fault() {
                        return Err(ChannelStepError::Protocol);
                    }
                    if self.saw_eof || self.saw_server_close {
                        return Ok(None);
                    }
                }
                None => return Ok(None),
            }
        }
    }

    fn verify_close_invariants(&self) -> std::result::Result<(), ChannelStepError> {
        if self.saw_eof
            && self.exit_status == Some(0)
            && !self.has_fatal_fault()
            && self.saw_server_close
            && self.buffered().is_empty()
        {
            Ok(())
        } else {
            Err(ChannelStepError::Protocol)
        }
    }

    fn consume_close_msg(
        &mut self,
        msg: Option<ChannelMsg>,
    ) -> std::result::Result<(), ChannelStepError> {
        match msg {
            Some(msg) => {
                if let Some(extra) = self.process_control(msg)
                    && !extra.is_empty()
                {
                    return Err(ChannelStepError::Protocol);
                }
                if self.has_fatal_fault() {
                    return Err(ChannelStepError::Protocol);
                }
                Ok(())
            }
            // Transport closed without delivering server SSH_MSG_CHANNEL_CLOSE.
            None => Err(ChannelStepError::Protocol),
        }
    }

    async fn wait_confirmed_close(
        &mut self,
        gate: &Gate,
        budget: StepBudget<'_>,
    ) -> std::result::Result<(), ChannelStepError> {
        if !self.buffered().is_empty() || self.has_fatal_fault() {
            return Err(ChannelStepError::Protocol);
        }
        let step_deadline = Instant::now() + SSH_PROGRESS_TIMEOUT;
        while !self.saw_server_close {
            let msg = self.next_msg(gate, budget, step_deadline).await?;
            self.consume_close_msg(msg)?;
        }
        self.verify_close_invariants()
    }

    async fn close_and_disconnect(self, handle: Handle<FileSshHandler>) {
        let _ = tokio::time::timeout(DISCONNECT_TIMEOUT, async {
            let _ = self.channel.close().await;
            let _ = handle.disconnect(Disconnect::ByApplication, "", "").await;
        })
        .await;
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Greeting {
    uid: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeAck {
    ok: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReaderReply {
    #[serde(default, deserialize_with = "crate::present")]
    length: Option<String>,
    #[serde(default, deserialize_with = "crate::present")]
    error: Option<String>,
}

fn parse_canonical_length(text: &str) -> Option<u64> {
    if text == "0" {
        return Some(0);
    }
    if text.is_empty() || text.starts_with('0') || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: u64 = text.parse().ok()?;
    (value <= i64::MAX as u64).then_some(value)
}

/// Map guest domain error codes fail-closed: Hub already validated the request
/// framing and syntax, so `"invalid_request"` is rejected as a protocol error
/// (`502 source_failed`), and `"directory_too_large"` is accepted only on `list`.
fn map_reader_error(op: FileOpKind, code: &str) -> Option<PreCommitOutcome> {
    match code {
        "path_not_found" => Some(PreCommitOutcome::Domain(PATH_NOT_FOUND)),
        "path_forbidden" => Some(PreCommitOutcome::Domain(PATH_FORBIDDEN)),
        "unsupported_path" => Some(PreCommitOutcome::Domain(UNSUPPORTED_PATH)),
        "directory_too_large" if op == FileOpKind::List => {
            Some(PreCommitOutcome::Domain(DIRECTORY_TOO_LARGE))
        }
        "source_changed" => Some(PreCommitOutcome::Domain(SOURCE_CHANGED)),
        "files_unavailable" => Some(PreCommitOutcome::FilesUnavailable),
        _ => None,
    }
}

fn frame_request(json: &str) -> Vec<u8> {
    let bytes = json.as_bytes();
    let mut framed = Vec::with_capacity(4 + bytes.len());
    framed.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    framed.extend_from_slice(bytes);
    framed
}

fn map_step_err(err: ChannelStepError, protocol_outcome: PreCommitOutcome) -> PreCommitOutcome {
    match err {
        ChannelStepError::Stopped => PreCommitOutcome::Stopped,
        ChannelStepError::Timeout => PreCommitOutcome::SourceTimeout,
        ChannelStepError::Protocol => protocol_outcome,
    }
}

struct StreamedReadState {
    reader: ReaderChannel,
    handle: Handle<FileSshHandler>,
    declared_len: u64,
}

enum PreparedResponse {
    ProbeOk,
    List(Vec<u8>),
    SmallRead(Vec<u8>),
    StreamedRead(Box<StreamedReadState>),
}

#[allow(clippy::too_many_arguments)]
async fn run_active(
    access: &Access,
    active: ActiveChannel,
    handle: Handle<FileSshHandler>,
    wire: Arc<SshWireFlags>,
    op: FileOp,
    conn_gate: ConnGate,
    request_received_at: Instant,
    pre_commit_deadline: Instant,
) -> std::result::Result<FileResponse, Error> {
    let op_kind = op.kind();
    let prepared = prepare_active(&active, handle, wire, &op, pre_commit_deadline).await;

    match prepared {
        Err(outcome) => map_pre_commit(
            active
                .finalize_before_commit(access, op_kind, outcome)
                .await,
        ),
        Ok(PreparedResponse::ProbeOk) => map_pre_commit(
            active
                .finalize_before_commit(access, op_kind, PreCommitOutcome::ProbeOk)
                .await,
        ),
        Ok(PreparedResponse::List(validated_json)) => {
            let (gate, holder) = active
                .confirm_and_bind(
                    access,
                    FileOpKind::List,
                    &conn_gate,
                    request_received_at,
                    pre_commit_deadline,
                )
                .await?;
            Ok(build_buffered_response(
                gate,
                holder,
                Bytes::from(validated_json),
                "application/json",
                false,
                conn_gate,
            ))
        }
        Ok(PreparedResponse::SmallRead(payload)) => {
            let (gate, holder) = active
                .confirm_and_bind(
                    access,
                    FileOpKind::Read,
                    &conn_gate,
                    request_received_at,
                    pre_commit_deadline,
                )
                .await?;
            Ok(build_buffered_response(
                gate,
                holder,
                Bytes::from(payload),
                "application/octet-stream",
                true,
                conn_gate,
            ))
        }
        Ok(PreparedResponse::StreamedRead(state)) => {
            start_streamed_read(
                access,
                active,
                state.reader,
                state.handle,
                state.declared_len,
                conn_gate,
                request_received_at,
            )
            .await
        }
    }
}

async fn prepare_active(
    active: &ActiveChannel,
    handle: Handle<FileSshHandler>,
    wire: Arc<SshWireFlags>,
    op: &FileOp,
    pre_commit_deadline: Instant,
) -> std::result::Result<PreparedResponse, PreCommitOutcome> {
    let gate = active.gate();
    let Some(policy) = &active.target().guest.files else {
        disconnect_bounded(handle).await;
        return Err(PreCommitOutcome::FilesUnavailable);
    };
    let expected_uid = policy.uid;

    // Open one SSH session channel and exec the exact fixed reader binary.
    let step_deadline = pre_commit_deadline.min(Instant::now() + SSH_PROGRESS_TIMEOUT);
    let channel = tokio::select! {
        biased;
        _ = gate.stopped() => {
            disconnect_bounded(handle).await;
            return Err(PreCommitOutcome::Stopped);
        }
        _ = sleep_until(step_deadline) => {
            disconnect_bounded(handle).await;
            return Err(PreCommitOutcome::SourceTimeout);
        }
        res = handle.channel_open_session() => match res {
            Ok(channel) => channel,
            Err(_) => {
                disconnect_bounded(handle).await;
                if gate.is_stopped() {
                    return Err(PreCommitOutcome::Stopped);
                }
                return Err(PreCommitOutcome::FilesUnavailable);
            }
        }
    };

    let exec_res = tokio::select! {
        biased;
        _ = gate.stopped() => Err(PreCommitOutcome::Stopped),
        _ = sleep_until(pre_commit_deadline.min(Instant::now() + SSH_PROGRESS_TIMEOUT)) => {
            Err(PreCommitOutcome::SourceTimeout)
        }
        res = channel.exec(true, READER_EXEC) => match res {
            Ok(()) => Ok(()),
            Err(_) if gate.is_stopped() => Err(PreCommitOutcome::Stopped),
            Err(_) => Err(PreCommitOutcome::FilesUnavailable),
        },
    };
    if let Err(outcome) = exec_res {
        let _ = tokio::time::timeout(DISCONNECT_TIMEOUT, async {
            let _ = channel.close().await;
            let _ = handle.disconnect(Disconnect::ByApplication, "", "").await;
        })
        .await;
        return Err(outcome);
    }

    let mut reader = ReaderChannel::new(channel, wire, gate.subscribe_stopped());
    let op_kind = op.kind();
    let greeting_bytes = match reader.read_frame(gate, pre_commit_deadline, true).await {
        Ok(bytes) => bytes,
        Err(err) => {
            reader.close_and_disconnect(handle).await;
            return Err(map_step_err(err, PreCommitOutcome::FilesUnavailable));
        }
    };

    let Some(greeting) = crate::json_object::<Greeting>(&greeting_bytes) else {
        reader.close_and_disconnect(handle).await;
        return Err(PreCommitOutcome::FilesUnavailable);
    };
    if greeting.uid != expected_uid || greeting.uid == 0 || !reader.exec_ok {
        reader.close_and_disconnect(handle).await;
        return Err(PreCommitOutcome::FilesUnavailable);
    }

    // Greeting verified under active grant; now transmit the operation frame + EOF.
    let request_json = match op {
        FileOp::Probe { .. } => r#"{"op":"probe"}"#.to_owned(),
        FileOp::List {
            root_id, path_b64, ..
        } => serde_json::json!({"op": "list", "rootId": root_id, "pathB64": path_b64}).to_string(),
        FileOp::Read {
            root_id, path_b64, ..
        } => serde_json::json!({"op": "read", "rootId": root_id, "pathB64": path_b64}).to_string(),
    };
    let framed = frame_request(&request_json);
    let send_res = tokio::select! {
        biased;
        _ = gate.stopped() => Err(PreCommitOutcome::Stopped),
        _ = sleep_until(pre_commit_deadline.min(Instant::now() + SSH_PROGRESS_TIMEOUT)) => {
            Err(PreCommitOutcome::SourceTimeout)
        }
        res = async {
            reader.channel.data(&framed[..]).await?;
            reader.channel.eof().await
        } => match res {
            Ok(()) => Ok(()),
            Err(_) if gate.is_stopped() => Err(PreCommitOutcome::Stopped),
            Err(_) => Err(PreCommitOutcome::SourceFailed),
        }
    };
    if let Err(outcome) = send_res {
        reader.close_and_disconnect(handle).await;
        return Err(outcome);
    }

    let reply_bytes = match reader.read_frame(gate, pre_commit_deadline, false).await {
        Ok(bytes) => bytes,
        Err(err) => {
            reader.close_and_disconnect(handle).await;
            let proto = if op_kind.is_probe() {
                PreCommitOutcome::FilesUnavailable
            } else {
                PreCommitOutcome::SourceFailed
            };
            return Err(map_step_err(err, proto));
        }
    };

    if op_kind.is_probe() {
        let ok = crate::json_object::<ProbeAck>(&reply_bytes).is_some_and(|ack| ack.ok);
        let res = if !ok {
            Err(PreCommitOutcome::FilesUnavailable)
        } else {
            reader
                .wait_confirmed_close(gate, StepBudget::Fixed(pre_commit_deadline))
                .await
                .map(|()| PreparedResponse::ProbeOk)
                .map_err(|err| map_step_err(err, PreCommitOutcome::FilesUnavailable))
        };
        reader.close_and_disconnect(handle).await;
        return res;
    }

    let Some(reply) = crate::json_object::<ReaderReply>(&reply_bytes) else {
        reader.close_and_disconnect(handle).await;
        return Err(PreCommitOutcome::SourceFailed);
    };
    match (reply.length, reply.error) {
        (None, Some(err_code)) => {
            let outcome = match map_reader_error(op_kind, &err_code) {
                Some(mapped) => match reader
                    .wait_confirmed_close(gate, StepBudget::Fixed(pre_commit_deadline))
                    .await
                {
                    Ok(()) => mapped,
                    Err(err) => map_step_err(err, PreCommitOutcome::SourceFailed),
                },
                None => PreCommitOutcome::SourceFailed,
            };
            reader.close_and_disconnect(handle).await;
            Err(outcome)
        }
        (Some(length_str), None) => {
            let Some(declared_len) = parse_canonical_length(&length_str) else {
                reader.close_and_disconnect(handle).await;
                return Err(PreCommitOutcome::SourceFailed);
            };
            match op_kind {
                FileOpKind::List => {
                    let res = collect_validated_list(
                        gate,
                        &mut reader,
                        declared_len,
                        pre_commit_deadline,
                    )
                    .await
                    .map(PreparedResponse::List);
                    reader.close_and_disconnect(handle).await;
                    res
                }
                FileOpKind::Read if declared_len <= TAIL_HOLD_BYTES => {
                    let res =
                        collect_small_read(gate, &mut reader, declared_len, pre_commit_deadline)
                            .await
                            .map(PreparedResponse::SmallRead);
                    reader.close_and_disconnect(handle).await;
                    res
                }
                FileOpKind::Read => Ok(PreparedResponse::StreamedRead(Box::new(
                    StreamedReadState {
                        reader,
                        handle,
                        declared_len,
                    },
                ))),
                FileOpKind::Probe => unreachable!(),
            }
        }
        _ => {
            reader.close_and_disconnect(handle).await;
            Err(PreCommitOutcome::SourceFailed)
        }
    }
}

async fn collect_validated_list(
    gate: &Gate,
    reader: &mut ReaderChannel,
    declared_len: u64,
    pre_commit_deadline: Instant,
) -> std::result::Result<Vec<u8>, PreCommitOutcome> {
    if declared_len > MAX_LIST_JSON_BYTES as u64 {
        return Err(PreCommitOutcome::SourceFailed);
    }
    let expected = declared_len as usize;
    let mut validator = ListValidator::new(expected);
    let mut received: usize = 0;
    let mut bytes_since_yield: usize = 0;

    while received < expected {
        let chunk = reader
            .read_data_chunk(gate, StepBudget::Fixed(pre_commit_deadline))
            .await
            .map_err(|err| map_step_err(err, PreCommitOutcome::SourceFailed))?
            .ok_or(PreCommitOutcome::SourceFailed)?;
        if received.saturating_add(chunk.len()) > expected {
            return Err(PreCommitOutcome::SourceFailed);
        }
        for sub in chunk.chunks(LIST_YIELD_SLICE) {
            if gate.is_stopped() {
                return Err(PreCommitOutcome::Stopped);
            }
            if Instant::now() >= pre_commit_deadline {
                return Err(PreCommitOutcome::SourceTimeout);
            }
            validator
                .push(sub)
                .map_err(|()| PreCommitOutcome::SourceFailed)?;
            received += sub.len();
            bytes_since_yield += sub.len();
            if received < expected && bytes_since_yield >= LIST_YIELD_SLICE {
                bytes_since_yield = 0;
                tokio::task::yield_now().await;
            }
        }
    }

    let validated_json = validator
        .finish()
        .map_err(|()| PreCommitOutcome::SourceFailed)?;
    reader
        .wait_confirmed_close(gate, StepBudget::Fixed(pre_commit_deadline))
        .await
        .map_err(|err| map_step_err(err, PreCommitOutcome::SourceFailed))?;
    Ok(validated_json)
}

async fn collect_small_read(
    gate: &Gate,
    reader: &mut ReaderChannel,
    declared_len: u64,
    pre_commit_deadline: Instant,
) -> std::result::Result<Vec<u8>, PreCommitOutcome> {
    let expected = declared_len as usize;
    let mut payload = Vec::with_capacity(expected);
    while payload.len() < expected {
        let chunk = reader
            .read_data_chunk(gate, StepBudget::Fixed(pre_commit_deadline))
            .await
            .map_err(|err| map_step_err(err, PreCommitOutcome::SourceFailed))?
            .ok_or(PreCommitOutcome::SourceFailed)?;
        if payload.len().saturating_add(chunk.len()) > expected {
            return Err(PreCommitOutcome::SourceFailed);
        }
        payload.extend_from_slice(&chunk);
    }

    // For N <= 65536 (including N = 0), wait for full source confirmation
    // BEFORE committing HTTP 200 headers.
    reader
        .wait_confirmed_close(gate, StepBudget::Fixed(pre_commit_deadline))
        .await
        .map_err(|err| map_step_err(err, PreCommitOutcome::SourceFailed))?;
    Ok(payload)
}

fn build_buffered_response(
    gate: Arc<Gate>,
    holder: Arc<SlotHolder>,
    payload: Bytes,
    content_type: &'static str,
    attachment: bool,
    conn_gate: ConnGate,
) -> FileResponse {
    let len = payload.len() as u64;
    if len == 0 {
        conn_gate.mark_body_complete();
    }
    let body = BufferedFileBody {
        data: (!payload.is_empty()).then_some(payload),
        gate,
        _holder: holder,
        conn_gate,
    };
    FileResponse::Stream(build_stream_response(
        len,
        content_type,
        attachment,
        Body::new(body),
    ))
}

type StreamItem = std::result::Result<Bytes, io::Error>;

async fn send_stream_chunk(
    tx: &mpsc::Sender<StreamItem>,
    item: Bytes,
    stopped_rx: &mut watch::Receiver<bool>,
    bound: &BoundConn,
    sleep: &mut Pin<Box<Sleep>>,
) -> std::result::Result<(), &'static str> {
    if *stopped_rx.borrow() {
        return Err("cancelled");
    }
    if Instant::now() >= bound.next_cumulative_deadline() {
        return Err("source_timeout");
    }
    match tx.try_send(Ok(item)) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Closed(_)) => Err("disconnected"),
        Err(mpsc::error::TrySendError::Full(item)) => {
            let permit = reserve_stream_permit(tx, stopped_rx, bound, sleep).await?;
            permit.send(item);
            Ok(())
        }
    }
}

async fn reserve_stream_permit(
    tx: &mpsc::Sender<StreamItem>,
    stopped_rx: &mut watch::Receiver<bool>,
    bound: &BoundConn,
    sleep: &mut Pin<Box<Sleep>>,
) -> std::result::Result<mpsc::OwnedPermit<StreamItem>, &'static str> {
    loop {
        if *stopped_rx.borrow() {
            return Err("cancelled");
        }
        let deadline = bound.next_cumulative_deadline();
        if Instant::now() >= deadline {
            return Err("source_timeout");
        }
        sleep.as_mut().reset(deadline);
        tokio::select! {
            biased;
            _ = async { let _ = stopped_rx.wait_for(|&stopped| stopped).await; } => {
                return Err("cancelled");
            }
            _ = sleep.as_mut() => {
                if Instant::now() >= bound.next_cumulative_deadline() {
                    return Err("source_timeout");
                }
            }
            res = tx.clone().reserve_owned() => match res {
                Ok(permit) => return Ok(permit),
                Err(_) => return Err("disconnected"),
            }
        }
    }
}

/// Coalesce prefix SSH chunks into outbound HTTP `Bytes` frames while recovering
/// the zero-copy fast path immediately after any short initial chunk (e.g. a
/// `16384 - 28` byte OpenSSH packet after the reply length header).
fn coalesce_prefix_chunk(
    chunk_buf: &mut Vec<u8>,
    chunk: Bytes,
    received: &mut u64,
    prefix_len: u64,
) -> [Option<Bytes>; 2] {
    let prefix_take = chunk.len();
    let end_of_prefix = *received + prefix_take as u64 == prefix_len;
    if chunk_buf.is_empty() && (prefix_take >= FAST_SEND_MIN_BYTES || end_of_prefix) {
        *received += prefix_take as u64;
        return [Some(chunk), None];
    }
    if !chunk_buf.is_empty() && prefix_take >= FAST_SEND_MIN_BYTES {
        *received += prefix_take as u64;
        if chunk_buf.len() + prefix_take <= CHUNK_BYTES {
            chunk_buf.extend_from_slice(&chunk);
            return [Some(Bytes::from(std::mem::take(chunk_buf))), None];
        }
        let prev = Bytes::from(std::mem::take(chunk_buf));
        return [Some(prev), Some(chunk)];
    }

    // Small trickle chunk (< FAST_SEND_MIN_BYTES): coalesce into `chunk_buf`.
    let mut out = [None, None];
    let mut out_idx = 0;
    let mut prefix_part = &chunk[..];
    while !prefix_part.is_empty() {
        if chunk_buf.is_empty() {
            let target = (prefix_len - *received).min(CHUNK_BYTES as u64) as usize;
            chunk_buf.reserve_exact(target);
        }
        let space = CHUNK_BYTES - chunk_buf.len();
        let take = space.min(prefix_part.len());
        chunk_buf.extend_from_slice(&prefix_part[..take]);
        prefix_part = &prefix_part[take..];
        *received += take as u64;
        if chunk_buf.len() == CHUNK_BYTES || *received == prefix_len {
            out[out_idx] = Some(Bytes::from(std::mem::take(chunk_buf)));
            out_idx += 1;
        }
    }
    out
}

async fn start_streamed_read(
    access: &Access,
    active: ActiveChannel,
    reader: ReaderChannel,
    handle: Handle<FileSshHandler>,
    declared_len: u64,
    conn_gate: ConnGate,
    request_received_at: Instant,
) -> std::result::Result<FileResponse, Error> {
    let bound = match conn_gate.bind(
        active.gate().clone(),
        active.holder().clone(),
        request_received_at,
    ) {
        Ok(bound) => bound,
        Err(BindError::CumulativeTimeout) => {
            reader.close_and_disconnect(handle).await;
            return map_pre_commit(
                active
                    .finalize_before_commit(
                        access,
                        FileOpKind::Read,
                        PreCommitOutcome::SourceTimeout,
                    )
                    .await,
            );
        }
        Err(BindError::GateStopped) => {
            reader.close_and_disconnect(handle).await;
            return map_pre_commit(
                active
                    .finalize_before_commit(access, FileOpKind::Read, PreCommitOutcome::Stopped)
                    .await,
            );
        }
        Err(BindError::ConnectionUnavailable) => {
            active.gate().stop("disconnected");
            active.disarm_and_drop();
            conn_gate.abort();
            reader.close_and_disconnect(handle).await;
            return Err(UNAVAILABLE);
        }
    };

    let (tx, rx) = mpsc::channel::<StreamItem>(READ_QUEUE_CHUNKS);
    let access_clone = access.clone();
    let conn_gate_pump = conn_gate.clone();
    let task_guard = access.tasks.guard();
    let body_gate = active.gate().clone();
    let body_holder = active.holder().clone();

    tokio::spawn(async move {
        // Rebind every captured holder AFTER `_task_guard` so local drop order
        // guarantees `bound`, `conn_gate_pump`, `tx`, `active`, `reader`, and
        // `handle` all drop BEFORE `_task_guard` signals `wait_ssh_drained()`.
        let _task_guard = task_guard;
        let conn_gate_pump = conn_gate_pump;
        let bound = bound;
        let tx = tx;
        let active = active;
        let mut reader = reader;
        let handle = handle;

        let prefix_len = declared_len - TAIL_HOLD_BYTES;
        let mut received: u64 = 0;
        let mut chunk_buf: Vec<u8> = Vec::new();
        let mut tail_buf: Vec<u8> = Vec::new();
        let mut stopped_rx = active.gate().subscribe_stopped();
        let mut send_sleep = Box::pin(sleep_until(Instant::now()));

        // Borrow `&active` inside the pump future so `DisarmStop` remains outside
        // and cannot overwrite explicit `source_failed`/`source_timeout` stop reasons.
        let result: std::result::Result<(mpsc::OwnedPermit<StreamItem>, Vec<u8>), &'static str> =
            async {
                while received < declared_len {
                    let mut chunk = match reader
                        .read_data_chunk(active.gate(), StepBudget::Streamed(&bound))
                        .await
                    {
                        Ok(Some(chunk)) => chunk,
                        Ok(None) => return Err("source_failed"),
                        Err(ChannelStepError::Stopped) => return Err("cancelled"),
                        Err(ChannelStepError::Timeout) => return Err("source_timeout"),
                        Err(ChannelStepError::Protocol) => return Err("source_failed"),
                    };
                    if received.saturating_add(chunk.len() as u64) > declared_len {
                        return Err("source_failed");
                    }

                    if received < prefix_len {
                        let prefix_take = (prefix_len - received).min(chunk.len() as u64) as usize;
                        let prefix_chunk = chunk.split_to(prefix_take);
                        let frames = coalesce_prefix_chunk(
                            &mut chunk_buf,
                            prefix_chunk,
                            &mut received,
                            prefix_len,
                        );
                        for to_send in frames.into_iter().flatten() {
                            tokio::task::consume_budget().await;
                            send_stream_chunk(
                                &tx,
                                to_send,
                                &mut stopped_rx,
                                &bound,
                                &mut send_sleep,
                            )
                            .await?;
                        }
                    }
                    if !chunk.is_empty() {
                        if tail_buf.is_empty() {
                            tail_buf.reserve_exact(TAIL_HOLD_BYTES as usize);
                        }
                        tail_buf.extend_from_slice(&chunk);
                        received += chunk.len() as u64;
                    }
                }

                if tail_buf.len() as u64 != TAIL_HOLD_BYTES {
                    return Err("source_failed");
                }

                // Hold the final 65536 bytes until the source confirms EOF + exit-status=0
                // + server SSH_MSG_CHANNEL_CLOSE without stderr or trailing bytes.
                match reader
                    .wait_confirmed_close(active.gate(), StepBudget::Streamed(&bound))
                    .await
                {
                    Ok(()) => {}
                    Err(ChannelStepError::Stopped) => return Err("cancelled"),
                    Err(ChannelStepError::Timeout) => return Err("source_timeout"),
                    Err(ChannelStepError::Protocol) => return Err("source_failed"),
                }

                // Reserve space in the bounded queue BEFORE committing `confirmed` so
                // slow-reader backpressure cannot cause a post-confirmed abort.
                tokio::task::consume_budget().await;
                let permit =
                    reserve_stream_permit(&tx, &mut stopped_rx, &bound, &mut send_sleep).await?;

                // Record confirmed source completion and re-check active grant before releasing tail.
                if active.confirm_live(&access_clone).await.is_err() || !active.gate().is_alive() {
                    return Err("cancelled");
                }

                Ok((permit, tail_buf))
            }
            .await;

        match result {
            Ok((permit, tail_buf)) => {
                // Disarm pre-commit guard and synchronously hand off the tail frame.
                active.disarm_and_drop();
                permit.send(Ok(Bytes::from(tail_buf)));
            }
            Err(reason) => {
                active.gate().stop(reason);
                active.disarm_and_drop();
                conn_gate_pump.abort();
                let _ = tx.try_send(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    reason,
                )));
            }
        }
        // Close the body channel immediately so Hyper can complete cleanly without
        // waiting on the bounded SSH disconnect teardown.
        drop(tx);
        reader.close_and_disconnect(handle).await;
    });

    let body = StreamedFileBody {
        rx,
        remaining: declared_len,
        gate: body_gate,
        _holder: body_holder,
        conn_gate,
        failed: false,
    };
    Ok(FileResponse::Stream(build_stream_response(
        declared_len,
        "application/octet-stream",
        true,
        Body::new(body),
    )))
}

fn build_stream_response(
    len: u64,
    content_type: &'static str,
    attachment: bool,
    body: Body,
) -> Response {
    let mut builder = axum::http::Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONNECTION, HeaderValue::from_static("close"));
    if attachment {
        builder = builder.header(header::CONTENT_DISPOSITION, "attachment");
    }
    builder.body(body).unwrap().into_response()
}

struct BufferedFileBody {
    data: Option<Bytes>,
    gate: Arc<Gate>,
    _holder: Arc<SlotHolder>,
    conn_gate: ConnGate,
}

impl Drop for BufferedFileBody {
    fn drop(&mut self) {
        if self.data.is_some() {
            self.gate.stop("disconnected");
            self.conn_gate.abort();
        }
    }
}

impl HttpBody for BufferedFileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        if !self.gate.is_alive() {
            self.conn_gate.abort();
            return Poll::Ready(Some(Err(io::ErrorKind::ConnectionAborted.into())));
        }
        if let Some(bytes) = self.data.take() {
            self.conn_gate.mark_body_complete();
            return Poll::Ready(Some(Ok(Frame::data(bytes))));
        }
        self.conn_gate.mark_body_complete();
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.data.as_ref().map_or(0, |b| b.len() as u64))
    }
}

struct StreamedFileBody {
    rx: mpsc::Receiver<std::result::Result<Bytes, io::Error>>,
    remaining: u64,
    gate: Arc<Gate>,
    _holder: Arc<SlotHolder>,
    conn_gate: ConnGate,
    failed: bool,
}

impl Drop for StreamedFileBody {
    fn drop(&mut self) {
        if self.remaining > 0 || self.failed {
            self.gate.stop("disconnected");
            self.conn_gate.abort();
        }
    }
}

impl HttpBody for StreamedFileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        if self.failed || !self.gate.is_alive() {
            self.failed = true;
            self.conn_gate.abort();
            return Poll::Ready(Some(Err(io::ErrorKind::ConnectionAborted.into())));
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(bytes))) => {
                if bytes.len() as u64 > self.remaining {
                    self.failed = true;
                    self.gate.stop("source_failed");
                    self.conn_gate.abort();
                    return Poll::Ready(Some(Err(io::ErrorKind::InvalidData.into())));
                }
                self.remaining -= bytes.len() as u64;
                if self.remaining == 0 {
                    self.conn_gate.mark_body_complete();
                }
                Poll::Ready(Some(Ok(Frame::data(bytes))))
            }
            Poll::Ready(Some(Err(err))) => {
                self.failed = true;
                self.conn_gate.abort();
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                if self.remaining != 0 {
                    self.failed = true;
                    self.gate.stop("source_failed");
                    self.conn_gate.abort();
                    Poll::Ready(Some(Err(io::ErrorKind::UnexpectedEof.into())))
                } else {
                    self.conn_gate.mark_body_complete();
                    Poll::Ready(None)
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0 && !self.failed
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

/// Streaming per-entry JSON validator for `list` responses.
/// Holds only the validated output buffer (<= 1 MiB), one current item buffer
/// (<= 1 KiB), and an inline 255-byte previous-name buffer for zero per-entry
/// heap allocations without materializing an intermediate `Vec<Entry>`.
struct ListValidator {
    expected_len: usize,
    out: Vec<u8>,
    state: ListState,
    item_buf: Vec<u8>,
    in_string: bool,
    escape: bool,
    depth: usize,
    count: usize,
    prev_name: [u8; targets::MAX_SEGMENT_BYTES],
    prev_len: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListState {
    Prefix(usize),
    FirstOrEnd,
    InObject,
    AfterObject,
    ExpectObject,
    AfterArray,
    Done,
}

const LIST_PREFIX: &[u8] = br#"{"items":["#;

fn borrowed_cow<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Cow<'de, str>, D::Error> {
    struct CowVisitor;
    impl<'de> serde::de::Visitor<'de> for CowVisitor {
        type Value = Cow<'de, str>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a string")
        }
        fn visit_borrowed_str<E: serde::de::Error>(
            self,
            v: &'de str,
        ) -> std::result::Result<Self::Value, E> {
            Ok(Cow::Borrowed(v))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            Ok(Cow::Owned(v.to_owned()))
        }
    }
    d.deserialize_str(CowVisitor)
}

fn present_cow<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Cow<'de, str>>, D::Error> {
    borrowed_cow(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawListItem<'a> {
    #[serde(borrow, deserialize_with = "borrowed_cow")]
    name_b64: Cow<'a, str>,
    #[serde(borrow, deserialize_with = "borrowed_cow")]
    kind: Cow<'a, str>,
    #[serde(borrow, default, deserialize_with = "present_cow")]
    size: Option<Cow<'a, str>>,
}

impl ListValidator {
    fn new(expected_len: usize) -> Self {
        Self {
            expected_len,
            out: Vec::with_capacity(expected_len.min(64 * 1024)),
            state: ListState::Prefix(0),
            item_buf: Vec::with_capacity(256),
            in_string: false,
            escape: false,
            depth: 0,
            count: 0,
            prev_name: [0u8; targets::MAX_SEGMENT_BYTES],
            prev_len: None,
        }
    }

    fn push(&mut self, bytes: &[u8]) -> std::result::Result<(), ()> {
        let needed = self.out.len().saturating_add(bytes.len());
        if needed > self.expected_len || needed > MAX_LIST_JSON_BYTES {
            return Err(());
        }
        if needed > self.out.capacity() {
            let target_cap = self
                .out
                .capacity()
                .saturating_mul(2)
                .max(needed)
                .min(self.expected_len);
            self.out.reserve_exact(target_cap - self.out.len());
        }
        for &b in bytes {
            self.feed_byte(b)?;
            self.out.push(b);
        }
        Ok(())
    }

    fn feed_byte(&mut self, b: u8) -> std::result::Result<(), ()> {
        match self.state {
            ListState::Prefix(idx) => {
                if b != LIST_PREFIX[idx] {
                    return Err(());
                }
                if idx + 1 == LIST_PREFIX.len() {
                    self.state = ListState::FirstOrEnd;
                } else {
                    self.state = ListState::Prefix(idx + 1);
                }
                Ok(())
            }
            ListState::FirstOrEnd => match b {
                b']' => {
                    self.state = ListState::AfterArray;
                    Ok(())
                }
                b'{' => self.begin_object(),
                _ => Err(()),
            },
            ListState::InObject => {
                if self.item_buf.len() >= MAX_LIST_ITEM_BYTES {
                    return Err(());
                }
                self.item_buf.push(b);
                if self.in_string {
                    if self.escape {
                        self.escape = false;
                    } else if b == b'\\' {
                        self.escape = true;
                    } else if b == b'"' {
                        self.in_string = false;
                    }
                    return Ok(());
                }
                match b {
                    b'"' => self.in_string = true,
                    b'{' => self.depth += 1,
                    b'}' => {
                        self.depth -= 1;
                        if self.depth == 0 {
                            self.validate_item()?;
                            self.item_buf.clear();
                            self.state = ListState::AfterObject;
                        }
                    }
                    _ => {}
                }
                Ok(())
            }
            ListState::AfterObject => match b {
                b',' => {
                    self.state = ListState::ExpectObject;
                    Ok(())
                }
                b']' => {
                    self.state = ListState::AfterArray;
                    Ok(())
                }
                _ => Err(()),
            },
            ListState::ExpectObject => match b {
                b'{' => self.begin_object(),
                _ => Err(()),
            },
            ListState::AfterArray => {
                if b == b'}' {
                    self.state = ListState::Done;
                    Ok(())
                } else {
                    Err(())
                }
            }
            ListState::Done => Err(()),
        }
    }

    fn begin_object(&mut self) -> std::result::Result<(), ()> {
        if self.count >= MAX_LIST_ENTRIES {
            return Err(());
        }
        self.item_buf.clear();
        self.item_buf.push(b'{');
        self.in_string = false;
        self.escape = false;
        self.depth = 1;
        self.state = ListState::InObject;
        Ok(())
    }

    fn validate_item(&mut self) -> std::result::Result<(), ()> {
        let text = std::str::from_utf8(&self.item_buf).map_err(|_| ())?;
        if text.trim_ascii_start().as_bytes().first() != Some(&b'{') {
            return Err(());
        }
        let item: RawListItem<'_> = serde_json::from_str(text).map_err(|_| ())?;
        if item.name_b64.len() < 2 || item.name_b64.len() > 340 {
            return Err(());
        }
        let mut decoded = [0u8; 260];
        let decoded_len = URL_SAFE_NO_PAD
            .decode_slice(item.name_b64.as_bytes(), &mut decoded)
            .map_err(|_| ())?;
        let raw_name = &decoded[..decoded_len];
        if raw_name.is_empty()
            || raw_name.len() > targets::MAX_SEGMENT_BYTES
            || raw_name == b"."
            || raw_name == b".."
            || raw_name.contains(&b'/')
            || raw_name.contains(&0)
        {
            return Err(());
        }
        let mut reencoded = [0u8; 344];
        let reencoded_len = URL_SAFE_NO_PAD
            .encode_slice(raw_name, &mut reencoded)
            .map_err(|_| ())?;
        if &reencoded[..reencoded_len] != item.name_b64.as_bytes() {
            return Err(());
        }
        match item.kind.as_ref() {
            "file" => {
                let size_str = item.size.as_deref().ok_or(())?;
                parse_canonical_length(size_str).ok_or(())?;
            }
            "directory" | "symlink" | "fifo" | "socket" | "block" | "character" | "other" => {
                if item.size.is_some() {
                    return Err(());
                }
            }
            _ => return Err(()),
        }
        if let Some(prev_len) = self.prev_len
            && &self.prev_name[..prev_len] >= raw_name
        {
            return Err(());
        }
        self.prev_name[..raw_name.len()].copy_from_slice(raw_name);
        self.prev_len = Some(raw_name.len());
        self.count += 1;
        Ok(())
    }

    fn finish(self) -> std::result::Result<Vec<u8>, ()> {
        if self.state == ListState::Done && self.out.len() == self.expected_len {
            Ok(self.out)
        } else {
            Err(())
        }
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use russh::keys::{
        PrivateKey,
        ssh_key::{
            certificate::{Builder, CertType},
            private::Ed25519Keypair,
        },
    };

    fn gen_key() -> PrivateKey {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        PrivateKey::from(Ed25519Keypair::from_seed(&seed))
    }

    #[tokio::test]
    async fn ssh_handler_rejects_certificates_mismatched_keys_and_rekey_rotation() {
        let expected_priv = gen_key();
        let expected_pub = expected_priv.public_key().clone();
        let other_priv = gen_key();
        let other_pub = other_priv.public_key().clone();

        // Build an OpenSSH host certificate wrapping the expected Ed25519 public key.
        let mut cert_builder =
            Builder::new(vec![0u8; 32], expected_pub.clone(), 0, u64::MAX).unwrap();
        cert_builder.cert_type(CertType::Host).unwrap();
        cert_builder.key_id("test-host").unwrap();
        cert_builder.valid_principal("guest.test").unwrap();
        let host_cert = cert_builder.sign(&other_priv).unwrap();

        let make_handler = || {
            let observed = Arc::new(Mutex::new(None));
            let mismatch = Arc::new(AtomicBool::new(false));
            let wire = Arc::new(SshWireFlags::default());
            let handler = FileSshHandler {
                expected_key: expected_pub.clone(),
                observed_key: observed.clone(),
                key_mismatch: mismatch.clone(),
                wire: wire.clone(),
            };
            (handler, observed, mismatch, wire)
        };

        // 1. Certificate wrapping the expected Ed25519 key MUST be rejected.
        let (mut h, obs, mismatch, _) = make_handler();
        let cert_arg = PublicKeyOrCertificate::Certificate(host_cert.clone());
        assert!(!h.check_server_key(&cert_arg).await.unwrap());
        assert!(mismatch.load(Ordering::Acquire));
        assert!(obs.lock().unwrap().is_none());

        // 2. Mismatched Ed25519 public key MUST be rejected.
        let (mut h, obs, mismatch, _) = make_handler();
        let other_arg = PublicKeyOrCertificate::PublicKey {
            key: other_pub.clone(),
            hash_alg: None,
        };
        assert!(!h.check_server_key(&other_arg).await.unwrap());
        assert!(mismatch.load(Ordering::Acquire));
        assert!(obs.lock().unwrap().is_none());

        // 3. Matching Ed25519 key succeeds, and rekey checks unchanged vs rotated vs cert.
        let (mut h, obs, mismatch, _) = make_handler();
        let ok_arg = PublicKeyOrCertificate::PublicKey {
            key: expected_pub.clone(),
            hash_alg: None,
        };
        assert!(h.check_server_key(&ok_arg).await.unwrap());
        assert!(!mismatch.load(Ordering::Acquire));
        assert!(obs.lock().unwrap().is_some());

        assert!(h.accept_rekey(&ok_arg, &ok_arg));
        assert!(!h.accept_rekey(&other_arg, &ok_arg));
        assert!(mismatch.load(Ordering::Acquire));

        let (h2, _, mismatch2, _) = make_handler();
        assert!(!h2.accept_rekey(&cert_arg, &ok_arg));
        assert!(mismatch2.load(Ordering::Acquire));

        // 4. pinned_ssh_config explicitly pins KEX, Ed25519, zero certs, AEAD ciphers,
        //    ETM MACs, and compression NONE regardless of crate feature unification.
        let cfg = pinned_ssh_config();
        assert_eq!(
            cfg.preferred.kex.as_ref(),
            &[
                russh::kex::CURVE25519,
                russh::kex::CURVE25519_PRE_RFC_8731,
                russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
                russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
            ]
        );
        assert_eq!(cfg.preferred.key.as_ref(), &[Algorithm::Ed25519]);
        assert!(cfg.preferred.host_key_certificates.is_empty());
        assert_eq!(
            cfg.preferred.cipher.as_ref(),
            &[russh::cipher::CHACHA20_POLY1305, russh::cipher::AES_256_GCM]
        );
        assert_eq!(
            cfg.preferred.mac.as_ref(),
            &[russh::mac::HMAC_SHA512_ETM, russh::mac::HMAC_SHA256_ETM]
        );
        assert_eq!(
            cfg.preferred.compression.as_ref(),
            &[russh::compression::NONE]
        );

        // 5. map_reader_error fails closed on guest `invalid_request` and `directory_too_large` on read.
        assert!(map_reader_error(FileOpKind::List, "invalid_request").is_none());
        assert!(map_reader_error(FileOpKind::Read, "invalid_request").is_none());
        assert!(map_reader_error(FileOpKind::Read, "directory_too_large").is_none());
        assert!(matches!(
            map_reader_error(FileOpKind::List, "directory_too_large"),
            Some(PreCommitOutcome::Domain(DIRECTORY_TOO_LARGE))
        ));

        // 6. Direct handler wire-fault hooks disconnect immediately and latch `wire.has_fault()`.
        let (h_data, _, _, w_data) = make_handler();
        assert!(h_data.on_data().is_ok());
        assert!(!w_data.has_fault());
        assert!(h_data.on_extended_data(&[]).is_ok());
        assert!(!w_data.has_fault());
        h_data.on_eof();
        assert!(matches!(h_data.on_data(), Err(russh::Error::Disconnect)));
        assert!(w_data.has_fault());

        let (h_ext_eof, _, _, w_ext_eof) = make_handler();
        h_ext_eof.on_eof();
        assert!(matches!(
            h_ext_eof.on_extended_data(&[]),
            Err(russh::Error::Disconnect)
        ));
        assert!(w_ext_eof.has_fault());

        let (h_stderr, _, _, w_stderr) = make_handler();
        assert!(matches!(
            h_stderr.on_extended_data(b"!"),
            Err(russh::Error::Disconnect)
        ));
        assert!(w_stderr.has_fault());

        let (h_sig, _, _, w_sig) = make_handler();
        assert!(matches!(
            h_sig.on_exit_signal(),
            Err(russh::Error::Disconnect)
        ));
        assert!(w_sig.has_fault());
    }

    #[test]
    fn prefix_coalescing_recovers_zero_copy_after_short_first_chunk() {
        // 1. OpenSSH CHAN_RBUF (16384) minus 28-byte reply frame leaves a 16356-byte first chunk.
        let prefix_len = (16_356 + 16_384 + 32_768 + 32_768) as u64;
        let mut buf = Vec::new();
        let mut received = 0u64;
        let mut collected1 = Vec::new();

        let first = Bytes::from(vec![1u8; 16_356]);
        let out1 = coalesce_prefix_chunk(&mut buf, first, &mut received, prefix_len);
        assert!(out1[0].is_none() && out1[1].is_none());
        assert_eq!(buf.len(), 16_356);

        // Next 16 KiB packet flushes `buf` (16356 + 16384 <= 65536) and leaves `buf` empty!
        let second = Bytes::from(vec![2u8; 16_384]);
        let out2 = coalesce_prefix_chunk(&mut buf, second, &mut received, prefix_len);
        assert_eq!(out2[0].as_ref().unwrap().len(), 16_356 + 16_384);
        assert!(out2[1].is_none());
        assert!(buf.is_empty());
        collected1.extend_from_slice(out2[0].as_ref().unwrap());

        // Subsequent 32 KiB packets pass through strictly zero-copy (same backing pointer)!
        let third = Bytes::from(vec![3u8; 32_768]);
        let third_ptr = third.as_ptr();
        let out3 = coalesce_prefix_chunk(&mut buf, third, &mut received, prefix_len);
        assert_eq!(out3[0].as_ref().unwrap().as_ptr(), third_ptr);
        assert!(out3[1].is_none());
        assert!(buf.is_empty());
        collected1.extend_from_slice(out3[0].as_ref().unwrap());
        let mut expected1 = vec![1u8; 16_356];
        expected1.extend_from_slice(&vec![2u8; 16_384]);
        expected1.extend_from_slice(&vec![3u8; 32_768]);
        assert_eq!(collected1, expected1);

        // 2. When `buf.len() + chunk.len() > CHUNK_BYTES`, flush `buf` and send `chunk` zero-copy!
        let mut buf2 = Vec::new();
        let mut rec2 = 0u64;
        let pref2 = (40_000 + 32_768 + 32_768) as u64;
        for _ in 0..4 {
            let small = Bytes::from(vec![4u8; 10_000]);
            let o = coalesce_prefix_chunk(&mut buf2, small, &mut rec2, pref2);
            assert!(o[0].is_none());
        }
        assert_eq!(buf2.len(), 40_000);
        let big = Bytes::from(vec![5u8; 32_768]);
        let big_ptr = big.as_ptr();
        let o_big = coalesce_prefix_chunk(&mut buf2, big, &mut rec2, pref2);
        assert_eq!(o_big[0].as_ref().unwrap().as_ref(), &vec![4u8; 40_000][..]);
        assert_eq!(o_big[1].as_ref().unwrap().as_ptr(), big_ptr);
        assert_eq!(o_big[1].as_ref().unwrap().as_ref(), &vec![5u8; 32_768][..]);
        assert!(buf2.is_empty());

        // 3. Tiny trickle chunks still coalesce into CHUNK_BYTES frames, with byte-exact order.
        let mut buf3 = Vec::new();
        let mut rec3 = 0u64;
        let pref3 = 70_000u64;
        let mut emitted = Vec::new();
        let mut collected3 = Vec::new();
        let mut expected3 = Vec::new();
        for i in 0..700u32 {
            let byte = (i & 0xFF) as u8;
            expected3.extend_from_slice(&[byte; 100]);
            let tiny = Bytes::from(vec![byte; 100]);
            for f in coalesce_prefix_chunk(&mut buf3, tiny, &mut rec3, pref3)
                .into_iter()
                .flatten()
            {
                emitted.push(f.len());
                collected3.extend_from_slice(&f);
            }
        }
        assert_eq!(emitted, vec![CHUNK_BYTES, 70_000 - CHUNK_BYTES]);
        assert_eq!(collected3, expected3);
        assert!(buf3.is_empty());

        // 4. Double-flush branch: one small chunk (< FAST_SEND_MIN_BYTES) both fills
        //    CHUNK_BYTES and reaches `prefix_len`, emitting two frames in a single call.
        let mut buf4 = Vec::new();
        let mut rec4 = 0u64;
        let pref4 = 70_000u64;
        let mut expected4 = Vec::new();
        for i in 0..6u8 {
            expected4.extend_from_slice(&vec![i + 10; 10_000]);
            let o = coalesce_prefix_chunk(
                &mut buf4,
                Bytes::from(vec![i + 10; 10_000]),
                &mut rec4,
                pref4,
            );
            assert!(o[0].is_none() && o[1].is_none());
        }
        assert_eq!(buf4.len(), 60_000);
        expected4.extend_from_slice(&vec![99u8; 10_000]);
        let dbl =
            coalesce_prefix_chunk(&mut buf4, Bytes::from(vec![99u8; 10_000]), &mut rec4, pref4);
        assert_eq!(dbl[0].as_ref().unwrap().len(), CHUNK_BYTES);
        assert_eq!(dbl[1].as_ref().unwrap().len(), 70_000 - CHUNK_BYTES);
        let mut collected4 = Vec::new();
        collected4.extend_from_slice(dbl[0].as_ref().unwrap());
        collected4.extend_from_slice(dbl[1].as_ref().unwrap());
        assert_eq!(collected4, expected4);
        assert!(buf4.is_empty());
    }

    #[test]
    fn list_validator_accepts_canonical_sorted_and_rejects_malformed_or_unsorted() {
        let ok = br#"{"items":[{"nameB64":"YS5iaW4","kind":"file","size":"3"},{"nameB64":"Yg","kind":"symlink"}]}"#;
        let mut v = ListValidator::new(ok.len());
        for chunk in ok.chunks(7) {
            v.push(chunk).unwrap();
        }
        assert_eq!(v.finish().unwrap(), ok);

        let empty = br#"{"items":[]}"#;
        let mut v = ListValidator::new(empty.len());
        v.push(empty).unwrap();
        assert_eq!(v.finish().unwrap(), empty);

        // Exact 4096 entries accepted; 4097 rejected.
        let build_list = |n: usize| -> Vec<u8> {
            let mut s = String::from(r#"{"items":["#);
            for i in 0..n {
                if i > 0 {
                    s.push(',');
                }
                let name = format!("f{i:04}");
                s.push_str(&format!(
                    r#"{{"nameB64":"{}","kind":"file","size":"0"}}"#,
                    URL_SAFE_NO_PAD.encode(name.as_bytes())
                ));
            }
            s.push_str("]}");
            s.into_bytes()
        };
        let ok_4096 = build_list(MAX_LIST_ENTRIES);
        let mut v = ListValidator::new(ok_4096.len());
        v.push(&ok_4096).unwrap();
        assert!(v.out.capacity() <= MAX_LIST_JSON_BYTES);
        assert_eq!(v.finish().unwrap().len(), ok_4096.len());

        let over_4097 = build_list(MAX_LIST_ENTRIES + 1);
        let mut v = ListValidator::new(over_4097.len());
        assert!(v.push(&over_4097).is_err());

        // Exact entry name length bound: 255 bytes (340 b64 chars) ok, 256 bytes rejected.
        let name_255 = URL_SAFE_NO_PAD.encode(vec![b'a'; targets::MAX_SEGMENT_BYTES]);
        assert_eq!(name_255.len(), 340);
        let ok_255 =
            format!(r#"{{"items":[{{"nameB64":"{name_255}","kind":"file","size":"0"}}]}}"#);
        let mut v = ListValidator::new(ok_255.len());
        v.push(ok_255.as_bytes()).unwrap();
        assert_eq!(v.finish().unwrap(), ok_255.as_bytes());

        let name_256 = URL_SAFE_NO_PAD.encode(vec![b'a'; targets::MAX_SEGMENT_BYTES + 1]);
        let bad_256 =
            format!(r#"{{"items":[{{"nameB64":"{name_256}","kind":"file","size":"0"}}]}}"#);
        let mut v = ListValidator::new(bad_256.len());
        assert!(
            v.push(bad_256.as_bytes())
                .and_then(|()| v.finish().map(|_| ()))
                .is_err()
        );

        for bad in [
            // Unsorted names ("b" before "a")
            &br#"{"items":[{"nameB64":"Yg","kind":"file","size":"0"},{"nameB64":"YQ","kind":"file","size":"0"}]}"#[..],
            // Duplicate name
            br#"{"items":[{"nameB64":"YQ","kind":"file","size":"0"},{"nameB64":"YQ","kind":"file","size":"0"}]}"#,
            // Size on non-file
            br#"{"items":[{"nameB64":"Yg","kind":"symlink","size":"0"}]}"#,
            // Null size on non-file
            br#"{"items":[{"nameB64":"Yg","kind":"symlink","size":null}]}"#,
            // Missing size on file
            br#"{"items":[{"nameB64":"YQ","kind":"file"}]}"#,
            // Leading zero on size
            br#"{"items":[{"nameB64":"YQ","kind":"file","size":"01"}]}"#,
            // Size > i64::MAX
            br#"{"items":[{"nameB64":"YQ","kind":"file","size":"9223372036854775808"}]}"#,
            // Slash in name
            br#"{"items":[{"nameB64":"YS9i","kind":"file","size":"0"}]}"#,
            // Dot and dotdot entries
            br#"{"items":[{"nameB64":"Lg","kind":"directory"}]}"#,
            br#"{"items":[{"nameB64":"Li4","kind":"directory"}]}"#,
            // NUL byte in name
            br#"{"items":[{"nameB64":"YQA","kind":"file","size":"0"}]}"#,
            // Non-canonical base64url (non-zero trailing pad bits: "YR" decodes to "a" like "YQ")
            br#"{"items":[{"nameB64":"YR","kind":"file","size":"0"}]}"#,
            // Duplicate key inside item
            br#"{"items":[{"nameB64":"YQ","nameB64":"YQ","kind":"file","size":"0"}]}"#,
            // Trailing comma
            br#"{"items":[{"nameB64":"YQ","kind":"file","size":"0"},]}"#,
            // Unknown kind
            br#"{"items":[{"nameB64":"YQ","kind":"weird"}]}"#,
        ] {
            let mut v = ListValidator::new(bad.len());
            assert!(
                v.push(bad).and_then(|()| v.finish().map(|_| ())).is_err(),
                "expected error for {}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
