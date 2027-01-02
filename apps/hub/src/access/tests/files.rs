use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::Body,
    http::{Request, header},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use russh::{
    Channel, ChannelId, MethodSet,
    keys::{PrivateKey, PublicKey, ssh_key::private::Ed25519Keypair},
    server::{self, Auth, ChannelOpenHandle, Handler, Msg, Session, VerifiedPublicKey},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::{Notify, oneshot, watch},
    time::timeout,
};
use tower::ServiceExt;

use super::{Client, Installation, Pause, field, id, invite_code, secret};
use crate::{
    Hub, router,
    security::id as rand_id,
    server::{FirstWritePause, serve, set_next_first_write_pause},
    store::Store,
    targets::{self, FilePolicy, RunningGuest, TargetInput},
};

struct TrackedTcpStream {
    inner: TcpStream,
    written: watch::Sender<usize>,
    total_written: Arc<AtomicUsize>,
}

impl AsyncRead for TrackedTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrackedTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = poll
            && n > 0
        {
            self.written.send_modify(|v| *v += n);
            self.total_written.fetch_add(n, Ordering::AcqRel);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// One-shot monotonic release latch backed by `watch::channel(false)`:
/// immune to lost wakeups regardless of whether `release()` runs before `wait()`.
#[derive(Clone)]
struct ReleaseLatch(watch::Sender<bool>);

impl ReleaseLatch {
    fn new() -> Self {
        Self(watch::channel(false).0)
    }

    fn release(&self) {
        self.0.send_replace(true);
    }

    async fn wait(&self) {
        let mut rx = self.0.subscribe();
        let _ = rx.wait_for(|&released| released).await;
    }
}

async fn wait_tcp_written_ge(written: &watch::Sender<usize>, target: usize) {
    let mut rx = written.subscribe();
    timeout(Duration::from_secs(5), rx.wait_for(|&n| n >= target))
        .await
        .expect("timed out waiting for mock SSH TCP bytes to flush")
        .expect("mock SSH TCP written channel closed");
}

async fn wait_tcp_written_gt(written: &watch::Sender<usize>, baseline: usize) {
    wait_tcp_written_ge(written, baseline.saturating_add(1)).await;
}

fn assert_store_consistent(inst: &Installation) {
    let dir = inst.root.path().join("data");
    let (ok, report) = Store::inspect(&dir).unwrap();
    assert!(ok, "Store::inspect failed:\n{report}");
    let reopened = Store::open(&dir).unwrap();
    let has_post_close_event = reopened
        .db
        .prepare(
            "SELECT 1 FROM access_events c
             JOIN access_events later
               ON later.attempt_id = c.attempt_id AND later.sequence > c.sequence
             WHERE c.action = 'close'",
        )
        .unwrap()
        .exists([])
        .unwrap();
    assert!(
        !has_post_close_event,
        "terminal close event must have the maximum sequence for every attempt_id"
    );
    drop(reopened);
}

fn gen_ed25519() -> PrivateKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    PrivateKey::from(Ed25519Keypair::from_seed(&seed))
}

fn frame(json: &str) -> Vec<u8> {
    let bytes = json.as_bytes();
    let mut out = Vec::with_capacity(4 + bytes.len());
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
    out
}

fn b64(s: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(s)
}

#[derive(Clone)]
enum MockAction {
    Normal,
    WrongGreetingUid(u32),
    StderrBeforeGreeting,
    NonZeroBeforeGreeting(u32),
    MalformedListUnsorted,
    DomainError {
        code: &'static str,
        crash_after: bool,
    },
    NonZeroExitAfterData(u32),
    MissingExitStatus,
    /// Send stderr data after payload (optionally waiting for client prefix latch first).
    StderrAfterData {
        after_prefix: Option<ReleaseLatch>,
    },
    ExtraByteAfterData,
    /// Send EOF then exit-status=0, then drop TCP transport WITHOUT server SSH_MSG_CHANNEL_CLOSE.
    DropBeforeCloseEofFirst {
        after_prefix: Option<ReleaseLatch>,
    },
    /// Send exit-status=0 then EOF, then drop TCP transport WITHOUT server SSH_MSG_CHANNEL_CLOSE.
    DropBeforeCloseExitFirst {
        after_prefix: Option<ReleaseLatch>,
    },
    /// Send N - 1 bytes then drop TCP transport.
    DropAtNMinusOne {
        after_prefix: Option<ReleaseLatch>,
    },
    /// Send all N bytes, then drop TCP transport before EOF / exit-status.
    DropAfterAllBytesBeforeExit {
        after_prefix: Option<ReleaseLatch>,
    },
    /// Stall forever inside exec (before sending greeting) until `release` opens.
    StallBeforeGreeting {
        entered: Arc<Notify>,
        release: ReleaseLatch,
    },
    /// Send all N bytes (including tail), then pause right before EOF + exit-status + CLOSE.
    PauseBeforeClose {
        entered: Arc<Notify>,
        release: ReleaseLatch,
    },
    /// Pause inside exec right after greeting, before replying to request.
    PauseAfterRequest {
        entered: Arc<Notify>,
        release: ReleaseLatch,
    },
    /// Send a domain error only after `release` opens.
    PauseThenDomainError {
        entered: Arc<Notify>,
        release: ReleaseLatch,
        code: &'static str,
    },
    /// Send ExitSignal instead of exit-status=0 after all bytes (optionally after prefix latch).
    ExitSignalAfterData {
        after_prefix: Option<ReleaseLatch>,
    },
    /// Send two EOF messages after all bytes.
    DuplicateEof,
    /// Send two exit-status=0 messages after all bytes.
    DuplicateExitStatus,
    /// Drop TCP after receiving request, before sending length frame.
    DropAfterGreetingBeforeLength,
    /// Send length frame then drop TCP before sending any payload byte.
    DropAfterLengthBeforeData,
    /// Send alternating 1-byte stdout and 1-byte stderr packets to test immediate disconnect.
    StderrStretchBurst {
        after_headers: Option<ReleaseLatch>,
    },
    /// Three deterministic barriers (before greeting, after request, before close) for timeout tests.
    StepBarriers {
        before_greeting: Option<(Arc<Notify>, ReleaseLatch)>,
        after_request: Option<(Arc<Notify>, ReleaseLatch)>,
        before_close: Option<(Arc<Notify>, ReleaseLatch)>,
    },
}

type MockStore = Arc<Mutex<HashMap<(String, Vec<u8>), Vec<u8>>>>;

#[derive(Clone)]
struct MockState {
    expected_user: String,
    expected_service_pub: PublicKey,
    uid: u32,
    files: MockStore,
    lists: MockStore,
    action: Arc<Mutex<MockAction>>,
    auth_attempts: Arc<AtomicUsize>,
    exec_commands: Arc<Mutex<Vec<Vec<u8>>>>,
    received_requests: Arc<AtomicUsize>,
    stall_before_kex: Arc<AtomicBool>,
    kex_entered: Arc<Notify>,
    kex_release: Arc<Notify>,
    burst_sent: Arc<AtomicUsize>,
    total_tcp_written: Arc<AtomicUsize>,
}

struct MockSshGuest {
    addr: SocketAddr,
    instance_id: String,
    host_pub: PublicKey,
    service_key: Arc<PrivateKey>,
    state: MockState,
    stop: Option<oneshot::Sender<()>>,
}

impl MockSshGuest {
    async fn start(uid: u32) -> Self {
        Self::start_with_keys(uid, gen_ed25519(), gen_ed25519()).await
    }

    async fn start_with_keys(uid: u32, host_key: PrivateKey, service_key: PrivateKey) -> Self {
        let host_pub = host_key.public_key().clone();
        let expected_service_pub = service_key.public_key().clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut cfg = server::Config::default();
        cfg.keys.push(host_key);
        cfg.methods = MethodSet::from(&[russh::MethodKind::PublicKey][..]);
        cfg.auth_rejection_time = Duration::from_millis(1);
        cfg.auth_rejection_time_initial = Some(Duration::from_millis(1));
        let cfg = Arc::new(cfg);

        let state = MockState {
            expected_user: "dev".to_owned(),
            expected_service_pub,
            uid,
            files: Arc::new(Mutex::new(HashMap::new())),
            lists: Arc::new(Mutex::new(HashMap::new())),
            action: Arc::new(Mutex::new(MockAction::Normal)),
            auth_attempts: Arc::new(AtomicUsize::new(0)),
            exec_commands: Arc::new(Mutex::new(Vec::new())),
            received_requests: Arc::new(AtomicUsize::new(0)),
            stall_before_kex: Arc::new(AtomicBool::new(false)),
            kex_entered: Arc::new(Notify::new()),
            kex_release: Arc::new(Notify::new()),
            burst_sent: Arc::new(AtomicUsize::new(0)),
            total_tcp_written: Arc::new(AtomicUsize::new(0)),
        };

        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let accept_state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let cfg = cfg.clone();
                        let st = accept_state.clone();
                        tokio::spawn(async move {
                            if st.stall_before_kex.load(Ordering::Acquire) {
                                st.kex_entered.notify_one();
                                st.kex_release.notified().await;
                                drop(stream);
                                return;
                            }
                            let (drop_tx, drop_rx) = oneshot::channel::<()>();
                            let (written, _written_rx) = watch::channel(0usize);
                            let tracked = TrackedTcpStream {
                                inner: stream,
                                written: written.clone(),
                                total_written: st.total_tcp_written.clone(),
                            };
                            let handler = MockHandler {
                                state: st,
                                drop_tx: Arc::new(Mutex::new(Some(drop_tx))),
                                written,
                                req_buf: Vec::new(),
                                handled: false,
                            };
                            let Ok((_handle, session)) = server::start_stream(cfg, tracked, handler).await else {
                                return;
                            };
                            tokio::select! {
                                biased;
                                _ = drop_rx => {
                                    // Abruptly drop TCP stream without sending SSH_MSG_CHANNEL_CLOSE.
                                }
                                _ = session => {}
                            }
                        });
                    }
                }
            }
        });

        Self {
            addr,
            instance_id: rand_id(),
            host_pub,
            service_key: Arc::new(service_key),
            state,
            stop: Some(stop_tx),
        }
    }

    fn set_file(&self, root: &str, path: &[u8], data: Vec<u8>) {
        self.state
            .files
            .lock()
            .unwrap()
            .insert((root.to_owned(), path.to_vec()), data);
    }

    fn set_list(&self, root: &str, path: &[u8], json_bytes: Vec<u8>) {
        self.state
            .lists
            .lock()
            .unwrap()
            .insert((root.to_owned(), path.to_vec()), json_bytes);
    }

    fn set_action(&self, action: MockAction) {
        *self.state.action.lock().unwrap() = action;
    }

    fn running_input(
        &self,
        generation: u64,
        start_marker: &str,
        files_enabled: bool,
    ) -> TargetInput {
        self.running_input_instance(&self.instance_id, generation, start_marker, files_enabled)
    }

    fn running_input_instance(
        &self,
        instance_id: &str,
        generation: u64,
        start_marker: &str,
        files_enabled: bool,
    ) -> TargetInput {
        let files = files_enabled.then(|| {
            let mut roots = BTreeMap::new();
            roots.insert("work".to_owned(), "/home/dev".to_owned());
            FilePolicy {
                uid: self.state.uid,
                roots,
            }
        });
        TargetInput::Running(Box::new(RunningGuest {
            generation,
            instance_id: instance_id.to_owned(),
            start_marker: Some(start_marker.to_owned()),
            address: self.addr,
            os_user: "dev".to_owned(),
            guest_host_key: self.host_pub.clone(),
            service_key: self.service_key.clone(),
            files,
        }))
    }
}

impl Drop for MockSshGuest {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
    }
}

struct MockHandler {
    state: MockState,
    drop_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    written: watch::Sender<usize>,
    req_buf: Vec<u8>,
    handled: bool,
}

impl Handler for MockHandler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.state.auth_attempts.fetch_add(1, Ordering::AcqRel);
        if user == self.state.expected_user
            && key.public_key.key_data() == self.state.expected_service_pub.key_data()
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state.exec_commands.lock().unwrap().push(data.to_vec());
        session.channel_success(channel)?;

        let action = self.state.action.lock().unwrap().clone();
        match action {
            MockAction::StallBeforeGreeting { entered, release } => {
                let handle = session.handle();
                tokio::spawn(async move {
                    entered.notify_one();
                    release.wait().await;
                    let _ = handle.close(channel).await;
                });
                return Ok(());
            }
            MockAction::StderrBeforeGreeting => {
                session.extended_data(channel, 1, b"boom".as_slice())?;
                session.eof(channel)?;
                session.exit_status_request(channel, 1)?;
                session.close(channel)?;
                return Ok(());
            }
            MockAction::NonZeroBeforeGreeting(code) => {
                session.eof(channel)?;
                session.exit_status_request(channel, code)?;
                session.close(channel)?;
                return Ok(());
            }
            MockAction::WrongGreetingUid(uid) => {
                let greet = frame(&format!(r#"{{"uid":{uid}}}"#));
                session.data(channel, greet)?;
                return Ok(());
            }
            MockAction::StepBarriers {
                before_greeting: Some((entered, release)),
                ..
            } => {
                let handle = session.handle();
                let uid = self.state.uid;
                tokio::spawn(async move {
                    entered.notify_one();
                    release.wait().await;
                    let _ = handle
                        .data(channel, frame(&format!(r#"{{"uid":{uid}}}"#)))
                        .await;
                });
                return Ok(());
            }
            _ => {}
        }

        let greet = frame(&format!(r#"{{"uid":{}}}"#, self.state.uid));
        session.data(channel, greet)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.req_buf.extend_from_slice(data);
        self.try_dispatch(channel, session)
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.try_dispatch(channel, session)
    }
}

impl MockHandler {
    fn try_dispatch(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        if self.handled || self.req_buf.len() < 4 {
            return Ok(());
        }
        let len = u32::from_be_bytes(self.req_buf[..4].try_into().unwrap()) as usize;
        if self.req_buf.len() < 4 + len {
            return Ok(());
        }
        self.handled = true;
        self.state.received_requests.fetch_add(1, Ordering::AcqRel);
        let req: Value = serde_json::from_slice(&self.req_buf[4..4 + len]).unwrap();
        let op = req["op"].as_str().unwrap().to_owned();
        let root_id = req["rootId"].as_str().unwrap_or("").to_owned();
        let path_raw = req["pathB64"]
            .as_str()
            .map(|p| URL_SAFE_NO_PAD.decode(p.as_bytes()).unwrap())
            .unwrap_or_default();

        let action = self.state.action.lock().unwrap().clone();
        let state = self.state.clone();
        let drop_tx = self.drop_tx.clone();
        let written = self.written.clone();
        let handle = session.handle();

        tokio::spawn(async move {
            match &action {
                MockAction::PauseAfterRequest { entered, release } => {
                    entered.notify_one();
                    release.wait().await;
                }
                MockAction::PauseThenDomainError {
                    entered,
                    release,
                    code,
                } => {
                    entered.notify_one();
                    release.wait().await;
                    let _ = handle
                        .data(channel, frame(&format!(r#"{{"error":"{code}"}}"#)))
                        .await;
                    let _ = handle.eof(channel).await;
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.close(channel).await;
                    return;
                }
                MockAction::StepBarriers {
                    after_request: Some((entered, release)),
                    ..
                } => {
                    entered.notify_one();
                    release.wait().await;
                }
                MockAction::DropAfterGreetingBeforeLength => {
                    if let Some(tx) = drop_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    return;
                }
                _ => {}
            }
            if op == "probe" {
                let _ = handle.data(channel, frame(r#"{"ok":true}"#)).await;
                let _ = handle.eof(channel).await;
                let _ = handle.exit_status_request(channel, 0).await;
                let _ = handle.close(channel).await;
                return;
            }
            if let MockAction::DomainError { code, crash_after } = action {
                let _ = handle
                    .data(channel, frame(&format!(r#"{{"error":"{code}"}}"#)))
                    .await;
                let _ = handle.eof(channel).await;
                let _ = handle
                    .exit_status_request(channel, u32::from(crash_after))
                    .await;
                let _ = handle.close(channel).await;
                return;
            }

            let payload: Vec<u8> = if op == "list" {
                if matches!(action, MockAction::MalformedListUnsorted) {
                    br#"{"items":[{"nameB64":"Yg","kind":"file","size":"0"},{"nameB64":"YQ","kind":"file","size":"0"}]}"#
                        .to_vec()
                } else {
                    let found = state
                        .lists
                        .lock()
                        .unwrap()
                        .get(&(root_id, path_raw))
                        .cloned();
                    found.unwrap_or_else(|| br#"{"items":[]}"#.to_vec())
                }
            } else {
                let found = state
                    .files
                    .lock()
                    .unwrap()
                    .get(&(root_id, path_raw))
                    .cloned();
                match found {
                    Some(v) => v,
                    None => {
                        let _ = handle
                            .data(channel, frame(r#"{"error":"path_not_found"}"#))
                            .await;
                        let _ = handle.eof(channel).await;
                        let _ = handle.exit_status_request(channel, 0).await;
                        let _ = handle.close(channel).await;
                        return;
                    }
                }
            };

            let declared_len = payload.len();
            let before_len = *written.borrow();
            let _ = handle
                .data(channel, frame(&format!(r#"{{"length":"{declared_len}"}}"#)))
                .await;

            match action {
                MockAction::DropAtNMinusOne { after_prefix } => {
                    wait_tcp_written_gt(&written, before_len).await;
                    let to_send = declared_len.saturating_sub(1);
                    let before_data = *written.borrow();
                    for chunk in payload[..to_send].chunks(32 * 1024) {
                        if handle.data(channel, chunk.to_vec()).await.is_err() {
                            return;
                        }
                    }
                    if to_send > 0 {
                        wait_tcp_written_ge(&written, before_data + to_send).await;
                    }
                    if let Some(gate) = after_prefix {
                        gate.wait().await;
                    }
                    if let Some(tx) = drop_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                }
                MockAction::DropAfterAllBytesBeforeExit { after_prefix } => {
                    wait_tcp_written_gt(&written, before_len).await;
                    let before_data = *written.borrow();
                    for chunk in payload.chunks(32 * 1024) {
                        if handle.data(channel, chunk.to_vec()).await.is_err() {
                            return;
                        }
                    }
                    if declared_len > 0 {
                        wait_tcp_written_ge(&written, before_data + declared_len).await;
                    }
                    if let Some(gate) = after_prefix {
                        gate.wait().await;
                    }
                    if let Some(tx) = drop_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                }
                MockAction::DropBeforeCloseEofFirst { after_prefix } => {
                    wait_tcp_written_gt(&written, before_len).await;
                    let before_data = *written.borrow();
                    for chunk in payload.chunks(32 * 1024) {
                        if handle.data(channel, chunk.to_vec()).await.is_err() {
                            return;
                        }
                    }
                    if declared_len > 0 {
                        wait_tcp_written_ge(&written, before_data + declared_len).await;
                    }
                    let before_eof = *written.borrow();
                    let _ = handle.eof(channel).await;
                    wait_tcp_written_gt(&written, before_eof).await;
                    let before_exit = *written.borrow();
                    let _ = handle.exit_status_request(channel, 0).await;
                    wait_tcp_written_gt(&written, before_exit).await;
                    if let Some(gate) = after_prefix {
                        gate.wait().await;
                    }
                    if let Some(tx) = drop_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                }
                MockAction::DropBeforeCloseExitFirst { after_prefix } => {
                    wait_tcp_written_gt(&written, before_len).await;
                    let before_data = *written.borrow();
                    for chunk in payload.chunks(32 * 1024) {
                        if handle.data(channel, chunk.to_vec()).await.is_err() {
                            return;
                        }
                    }
                    if declared_len > 0 {
                        wait_tcp_written_ge(&written, before_data + declared_len).await;
                    }
                    let before_exit = *written.borrow();
                    let _ = handle.exit_status_request(channel, 0).await;
                    wait_tcp_written_gt(&written, before_exit).await;
                    let before_eof = *written.borrow();
                    let _ = handle.eof(channel).await;
                    wait_tcp_written_gt(&written, before_eof).await;
                    if let Some(gate) = after_prefix {
                        gate.wait().await;
                    }
                    if let Some(tx) = drop_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                }
                MockAction::PauseBeforeClose { entered, release } => {
                    for chunk in payload.chunks(32 * 1024) {
                        if handle.data(channel, chunk.to_vec()).await.is_err() {
                            return;
                        }
                    }
                    entered.notify_one();
                    release.wait().await;
                    let _ = handle.eof(channel).await;
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.close(channel).await;
                }
                MockAction::NonZeroExitAfterData(code) => {
                    for chunk in payload.chunks(32 * 1024) {
                        let _ = handle.data(channel, chunk.to_vec()).await;
                    }
                    let _ = handle.eof(channel).await;
                    let _ = handle.exit_status_request(channel, code).await;
                    let _ = handle.close(channel).await;
                }
                MockAction::MissingExitStatus => {
                    for chunk in payload.chunks(32 * 1024) {
                        let _ = handle.data(channel, chunk.to_vec()).await;
                    }
                    let _ = handle.eof(channel).await;
                    let _ = handle.close(channel).await;
                }
                MockAction::StderrAfterData { after_prefix } => {
                    for chunk in payload.chunks(32 * 1024) {
                        if handle.data(channel, chunk.to_vec()).await.is_err() {
                            return;
                        }
                    }
                    if let Some(gate) = after_prefix {
                        gate.wait().await;
                    }
                    let _ = handle.extended_data(channel, 1, b"err".as_slice()).await;
                    let _ = handle.eof(channel).await;
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.close(channel).await;
                }
                MockAction::ExtraByteAfterData => {
                    for chunk in payload.chunks(32 * 1024) {
                        let _ = handle.data(channel, chunk.to_vec()).await;
                    }
                    let _ = handle.data(channel, vec![0xFF]).await;
                    let _ = handle.eof(channel).await;
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.close(channel).await;
                }
                MockAction::ExitSignalAfterData { after_prefix } => {
                    for chunk in payload.chunks(32 * 1024) {
                        if handle.data(channel, chunk.to_vec()).await.is_err() {
                            return;
                        }
                    }
                    if let Some(gate) = after_prefix {
                        gate.wait().await;
                    }
                    let _ = handle.eof(channel).await;
                    let _ = handle
                        .exit_signal_request(
                            channel,
                            russh::Sig::KILL,
                            false,
                            String::new(),
                            String::new(),
                        )
                        .await;
                    let _ = handle.close(channel).await;
                }
                MockAction::DuplicateEof => {
                    for chunk in payload.chunks(32 * 1024) {
                        let _ = handle.data(channel, chunk.to_vec()).await;
                    }
                    let _ = handle.eof(channel).await;
                    let _ = handle.eof(channel).await;
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.close(channel).await;
                }
                MockAction::DuplicateExitStatus => {
                    for chunk in payload.chunks(32 * 1024) {
                        let _ = handle.data(channel, chunk.to_vec()).await;
                    }
                    let _ = handle.eof(channel).await;
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.close(channel).await;
                }
                MockAction::DropAfterLengthBeforeData => {
                    wait_tcp_written_gt(&written, before_len).await;
                    if let Some(tx) = drop_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                }
                MockAction::StderrStretchBurst { after_headers } => {
                    if let Some(gate) = after_headers {
                        gate.wait().await;
                    }
                    state.burst_sent.store(0, Ordering::Release);
                    for i in 0..512usize {
                        if handle.data(channel, vec![(i & 0xFF) as u8]).await.is_err() {
                            return;
                        }
                        if handle.extended_data(channel, 1, vec![b'!']).await.is_err() {
                            return;
                        }
                        state.burst_sent.fetch_add(1, Ordering::AcqRel);
                        tokio::task::yield_now().await;
                    }
                    let _ = handle.eof(channel).await;
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.close(channel).await;
                }
                MockAction::StepBarriers { before_close, .. } => {
                    for chunk in payload.chunks(32 * 1024) {
                        if handle.data(channel, chunk.to_vec()).await.is_err() {
                            return;
                        }
                    }
                    if let Some((entered, release)) = before_close {
                        entered.notify_one();
                        release.wait().await;
                    }
                    let _ = handle.eof(channel).await;
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.close(channel).await;
                }
                _ => {
                    for chunk in payload.chunks(32 * 1024) {
                        if handle.data(channel, chunk.to_vec()).await.is_err() {
                            return;
                        }
                    }
                    let _ = handle.eof(channel).await;
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.close(channel).await;
                }
            }
        });
        Ok(())
    }
}

struct LiveServer {
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
}

impl LiveServer {
    async fn start(hub: Hub) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let routes = router(&hub);
        let (ready_tx, ready_rx) = oneshot::channel();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(serve(
            listener,
            routes,
            hub,
            async move {
                let _ = stop_rx.await;
            },
            move || {
                let _ = ready_tx.send(());
                Ok(())
            },
        ));
        ready_rx.await.unwrap();
        Self {
            addr,
            stop: Some(stop_tx),
            task: Some(task),
        }
    }

    async fn shutdown(mut self) -> anyhow::Result<()> {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            timeout(Duration::from_secs(10), task)
                .await
                .unwrap()
                .unwrap()
        } else {
            Ok(())
        }
    }
}

struct RawHttpResponse {
    status: u16,
    headers: HashMap<String, Vec<String>>,
    body: Vec<u8>,
}

async fn raw_http_post(
    addr: SocketAddr,
    path: &str,
    bearer: &str,
    json_body: &str,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<RawHttpResponse> {
    let mut stream = TcpStream::connect(addr).await?;
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        json_body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(json_body);
    stream.write_all(req.as_bytes()).await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    parse_raw_http(&raw)
}

/// Sends a raw HTTP/1.1 POST request and notifies `prefix_ready` once HTTP
/// response headers plus at least `min_body_bytes` of body have arrived, then
/// continues draining until EOF. Eliminates pre-commit/pump timing races in tests.
async fn raw_http_post_wait_prefix(
    addr: SocketAddr,
    raw_request: String,
    min_body_bytes: usize,
    prefix_ready: oneshot::Sender<()>,
) -> std::io::Result<RawHttpResponse> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(raw_request.as_bytes()).await?;
    let mut raw = Vec::new();
    let mut ready = Some(prefix_ready);
    let mut header_end: Option<usize> = None;
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if header_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
        }
        if ready.is_some()
            && let Some(h_end) = header_end
            && raw.len().saturating_sub(h_end) >= min_body_bytes
            && let Some(tx) = ready.take()
        {
            let _ = tx.send(());
        }
    }
    parse_raw_http(&raw)
}

async fn wait_audit_settled(inst: &Installation) -> usize {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let rows = audit_rows(inst);
        let pending = rows
            .iter()
            .filter(|r| r.0 == "pending" && r.1 == "allowed")
            .count();
        let stops = rows.iter().filter(|r| r.0 == "stop").count();
        let closes = rows.iter().filter(|r| r.0 == "close").count();
        if pending == stops && stops == closes {
            return rows.len();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for audit to settle (pending={pending}, stop={stops}, close={closes})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_audit_closes(
    inst: &Installation,
    rows_before: usize,
    expected_closes: usize,
) -> Vec<AuditRow> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let rows = audit_rows(inst);
        let delta = &rows[rows_before..];
        if delta.iter().filter(|r| r.0 == "close").count() >= expected_closes {
            return delta.to_vec();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {expected_closes} audit close rows (got {})",
            delta.iter().filter(|r| r.0 == "close").count()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn parse_raw_http(raw: &[u8]) -> std::io::Result<RawHttpResponse> {
    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!("incomplete HTTP response ({} bytes)", raw.len()),
        ));
    };
    let head = std::str::from_utf8(&raw[..pos]).unwrap();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers
                .entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_owned());
        }
    }
    Ok(RawHttpResponse {
        status,
        headers,
        body: raw[pos + 4..].to_vec(),
    })
}

type AuditRow = (
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn audit_rows(inst: &Installation) -> Vec<AuditRow> {
    let db = inst.read_only();
    let mut stmt = db
        .prepare(
            "SELECT action, result, reason, space_id, target_id, subject_id, grant_id
             FROM access_events ORDER BY rowid ASC",
        )
        .unwrap();
    stmt.query_map([], |r| {
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
            r.get(6)?,
        ))
    })
    .unwrap()
    .collect::<Result<Vec<_>, _>>()
    .unwrap()
}

type LatestAudit = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn latest_audit_for(inst: &Installation, action: &str) -> LatestAudit {
    let db = inst.read_only();
    db.query_row(
        "SELECT result, reason, space_id, target_id, subject_id, grant_id
         FROM access_events WHERE action=? ORDER BY rowid DESC LIMIT 1",
        [action],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        },
    )
    .unwrap()
}

struct SpaceFixture {
    admin: Client,
    space_val: Value,
    space_id: String,
    membership_id: String,
    bearer: Client,
    token_id: String,
    token_secret: String,
}

async fn setup_space_and_token(hub: &Hub, inst: &Installation) -> SpaceFixture {
    let admin = Client::new(hub).login("Admin", &inst.password).await;
    let team_id = admin.team("Work").await;
    let space_val = admin.get(&format!("/spaces/{team_id}")).await;
    let membership_id = field(&space_val, "membershipId").to_owned();
    let created = admin.issue(&space_val, "file-cli").await;
    let token_id = id(&created).to_owned();
    let token_secret = field(&created, "token").to_owned();
    let bearer = Client::new(hub).bearer(&token_secret);
    SpaceFixture {
        admin,
        space_val,
        space_id: team_id,
        membership_id,
        bearer,
        token_id,
        token_secret,
    }
}

#[tokio::test]
async fn http_contract_seven_step_order_and_bearer_audit_hygiene() {
    let inst = Installation::new();
    let hub = inst.start();
    let guest = MockSshGuest::start(1000).await;
    guest.set_file("work", b"a.bin", b"hello".to_vec());

    let fix = setup_space_and_token(&hub, &inst).await;
    let other_space = fix.admin.team("Second").await;

    let env_id = rand_id();
    let foreign_env = rand_id();
    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        guest.running_input(1, "start-1", true),
    )
    .await
    .unwrap();
    hub.set_target(
        other_space.clone(),
        foreign_env.clone(),
        guest.running_input_instance(&rand_id(), 1, "start-f", true),
    )
    .await
    .unwrap();

    let anon = Client::new(&hub);
    let base = format!("/spaces/{}/environments/{env_id}/files", fix.space_id);

    // 1. Anonymous gets 401 with WWW-Authenticate: Bearer on valid JSON bodies without membershipId,
    //    and 400 on structurally missing required fields or explicit null membershipId (zero SSH).
    let sample_binding = json!({
        "bindingId": rand_id(),
        "generation": 1,
        "guestRunId": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    });
    anon.call("POST", &format!("{base}/probe"), json!({}), 401)
        .await;
    anon.call(
        "POST",
        &format!("{base}/list"),
        json!({"binding": sample_binding, "rootId": "work", "pathB64": ""}),
        401,
    )
    .await;
    anon.call(
        "POST",
        &format!("{base}/read"),
        json!({"binding": sample_binding, "rootId": "work", "pathB64": b64(b"a.bin")}),
        401,
    )
    .await;
    anon.call("POST", &format!("{base}/list"), json!({}), 400)
        .await;
    anon.call(
        "POST",
        &format!("{base}/probe"),
        json!({"membershipId": null}),
        400,
    )
    .await;

    // 2. Non-POST methods return 405 with Allow: POST.
    for sub in ["probe", "list", "read"] {
        for method in ["GET", "HEAD", "PUT", "DELETE"] {
            let req = anon.request(method, &format!("{base}/{sub}"), Value::Null);
            let (headers, _) = anon.send(req, 405).await;
            assert_eq!(headers[header::ALLOW], "POST");
        }
    }

    // 3. Session requires non-null valid membershipId; explicit null -> 400.
    let e = fix
        .admin
        .call("POST", &format!("{base}/probe"), json!({}), 400)
        .await;
    assert_eq!(field(&e, "error"), "invalid_request");
    fix.admin
        .call(
            "POST",
            &format!("{base}/probe"),
            json!({"membershipId": null}),
            400,
        )
        .await;
    fix.admin
        .call(
            "POST",
            &format!("{base}/probe"),
            json!({"membershipId": "bad"}),
            400,
        )
        .await;
    // Valid-looking wrong membershipId -> 404.
    fix.admin
        .call(
            "POST",
            &format!("{base}/probe"),
            json!({"membershipId": rand_id()}),
            404,
        )
        .await;

    // 4. Bearer rejects membershipId (both null at step 2 and string at step 4) with 400
    //    and NEVER attributes the token's own space_id/grant_id in access_events!
    let e = fix
        .bearer
        .call(
            "POST",
            &format!("{base}/probe"),
            json!({"membershipId": null}),
            400,
        )
        .await;
    assert_eq!(field(&e, "error"), "invalid_request");

    fix.bearer
        .call(
            "POST",
            &format!("{base}/probe"),
            json!({"membershipId": fix.membership_id}),
            400,
        )
        .await;
    let (_, reason, sp, _, _, gr) = latest_audit_for(&inst, "probe_files");
    assert_eq!(reason, "invalid_request");
    assert!(sp.is_none(), "bearer form denial must not log space_id");
    assert!(gr.is_none(), "bearer form denial must not log grant_id");
    assert!(
        audit_rows(&inst)
            .iter()
            .filter(|r| r.0 == "probe_files" && r.2 == "invalid_request")
            .all(|r| r.3.is_none() && r.6.is_none()),
        "no probe_files invalid_request row may carry space_id or grant_id"
    );

    // 5. Automation token on nonexistent / non-hex / foreign space -> 404 with NULL grant_id and no token space leak!
    let auto = fix
        .admin
        .create(
            &format!("/admin/spaces/{}/automations", fix.space_id),
            json!({"name": "ci", "revision": 1}),
        )
        .await;
    let auto_bearer = Client::new(&hub).bearer(field(&auto, "token"));
    for bad_space in [rand_id(), "not-hex".to_owned(), other_space.clone()] {
        auto_bearer
            .call(
                "POST",
                &format!("/spaces/{bad_space}/environments/{env_id}/files/probe"),
                json!({}),
                404,
            )
            .await;
        let (_, _, sp, _, _, gr) = latest_audit_for(&inst, "probe_files");
        if bad_space != other_space {
            assert!(sp.is_none(), "absent space must not log token's space_id");
        } else {
            assert_eq!(sp.as_deref(), Some(other_space.as_str()));
        }
        assert!(
            gr.is_none(),
            "foreign/absent space must not log token's grant_id"
        );
    }

    // 6. Probe succeeds for session, sets X-Content-Type-Options: nosniff, returns binding,
    //    and records `confirmed (allowed, ok)` without a duplicate `probe_files (allowed, ok)`.
    let probe_rows_before = audit_rows(&inst).len();
    let probe_req = fix.admin.request(
        "POST",
        &format!("{base}/probe"),
        json!({"membershipId": fix.membership_id}),
    );
    let (probe_headers, probed) = fix.admin.send(probe_req, 200).await;
    assert_eq!(probe_headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(field(&probed, "state"), "prepared");
    assert_eq!(probed["binding"]["generation"], 1);
    assert_eq!(
        field(&probed["binding"], "guestRunId"),
        targets::guest_run_id_for(&guest.host_pub).unwrap()
    );
    let probe_delta = wait_audit_closes(&inst, probe_rows_before, 1).await;
    assert_eq!(
        probe_delta
            .iter()
            .filter(|r| r.0 == "confirmed" && r.1 == "allowed" && r.2 == "ok")
            .count(),
        1,
        "successful probe must emit confirmed(allowed, ok)"
    );
    assert_eq!(
        probe_delta
            .iter()
            .filter(|r| r.0 == "probe_files" && r.1 == "allowed" && r.2 == "ok")
            .count(),
        1,
        "successful probe must record probe_files(allowed, ok) only at admission, without duplicating it at completion"
    );
    assert_eq!(
        probe_delta
            .iter()
            .filter(|r| r.0 == "stop" && r.1 == "allowed" && r.2 == "completed")
            .count(),
        1,
        "successful probe must record stop(completed), not cancelled"
    );
    assert_eq!(
        probe_delta
            .iter()
            .filter(|r| r.0 == "close" && r.1 == "allowed" && r.2 == "completed")
            .count(),
        1,
        "successful probe must record close(completed), not cancelled"
    );
    assert_eq!(
        probe_delta.iter().filter(|r| r.2 == "cancelled").count(),
        0,
        "successful probe must not record cancelled"
    );
    let binding = probed["binding"].clone();
    assert_eq!(
        guest.state.exec_commands.lock().unwrap()[0],
        b"/usr/libexec/envalley-reader"
    );

    // 7. Request form edge cases: positional array binding, generation bounds (0 and 2^53),
    //    duplicate valid JSON keys, bad guestRunId, empty read path.
    fix.bearer
        .call(
            "POST",
            &format!("{base}/list"),
            json!({"binding": [binding["bindingId"], 1, "container:run-1/ok+1"], "rootId": "work", "pathB64": ""}),
            400,
        )
        .await;
    for bad_gen in [0u64, 9_007_199_254_740_992u64] {
        let mut b = binding.clone();
        b["generation"] = json!(bad_gen);
        fix.bearer
            .call(
                "POST",
                &format!("{base}/list"),
                json!({"binding": b, "rootId": "work", "pathB64": ""}),
                400,
            )
            .await;
    }
    fix.bearer
        .call(
            "POST",
            &format!("{base}/read"),
            json!({"binding": binding, "rootId": "work", "pathB64": ""}),
            400,
        )
        .await;
    for bad_run in ["", "has space", "bad\x01ctrl", &"x".repeat(129)] {
        let mut b = binding.clone();
        b["guestRunId"] = json!(bad_run);
        fix.bearer
            .call(
                "POST",
                &format!("{base}/list"),
                json!({"binding": b, "rootId": "work", "pathB64": ""}),
                400,
            )
            .await;
    }
    // Duplicate valid JSON keys on /probe (membershipId) and /list (rootId) -> 400.
    let dup_probe_body = format!(
        r#"{{"membershipId":"{}","membershipId":"{}"}}"#,
        fix.membership_id, fix.membership_id
    );
    let dup_probe_req = Request::builder()
        .method("POST")
        .uri(format!("/api{base}/probe"))
        .header(header::HOST, "localhost:9000")
        .header(header::ORIGIN, "http://localhost:9000")
        .header("x-envalley-request", "1")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, fix.admin.headers[header::COOKIE].clone())
        .header("x-csrf-token", fix.admin.headers["x-csrf-token"].clone())
        .body(Body::from(dup_probe_body))
        .unwrap();
    fix.admin.send(dup_probe_req, 400).await;

    let dup_list_body = format!(
        r#"{{"binding":{},"rootId":"work","rootId":"work","pathB64":""}}"#,
        binding
    );
    let dup_list_req = Request::builder()
        .method("POST")
        .uri(format!("/api{base}/list"))
        .header(header::HOST, "localhost:9000")
        .header(header::ORIGIN, "http://localhost:9000")
        .header("x-envalley-request", "1")
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::AUTHORIZATION,
            fix.bearer.headers[header::AUTHORIZATION].clone(),
        )
        .body(Body::from(dup_list_body))
        .unwrap();
    fix.bearer.send(dup_list_req, 400).await;

    // 8. Target lookup no-oracle & binding mismatch order (zero SSH!).
    let ssh_before = guest.state.auth_attempts.load(Ordering::Acquire);
    let mut stale_binding = binding.clone();
    stale_binding["generation"] = json!(99);

    for target_env in [rand_id(), foreign_env.clone()] {
        for b in [&binding, &stale_binding] {
            fix.bearer
                .call(
                    "POST",
                    &format!(
                        "/spaces/{}/environments/{target_env}/files/list",
                        fix.space_id
                    ),
                    json!({"binding": b, "rootId": "work", "pathB64": ""}),
                    404,
                )
                .await;
        }
    }
    // Unknown rootId: fresh binding -> 404, stale binding -> 409!
    let e = fix
        .bearer
        .call(
            "POST",
            &format!("{base}/list"),
            json!({"binding": binding, "rootId": "missing", "pathB64": ""}),
            404,
        )
        .await;
    assert_eq!(field(&e, "error"), "not_found");
    let e = fix
        .bearer
        .call(
            "POST",
            &format!("{base}/list"),
            json!({"binding": stale_binding, "rootId": "missing", "pathB64": ""}),
            409,
        )
        .await;
    assert_eq!(field(&e, "error"), "stale_target");

    // Separate bindingId / generation / guestRunId mismatches -> 409 without SSH.
    let mut bad_bid = binding.clone();
    bad_bid["bindingId"] = json!(rand_id());
    let mut bad_gen = binding.clone();
    bad_gen["generation"] = json!(2);
    let mut bad_run = binding.clone();
    bad_run["guestRunId"] = json!("container:other-run/ok+1_2.3-4");
    for b in [bad_bid, bad_gen, bad_run] {
        let e = fix
            .bearer
            .call(
                "POST",
                &format!("{base}/read"),
                json!({"binding": b, "rootId": "work", "pathB64": b64(b"a.bin")}),
                409,
            )
            .await;
        assert_eq!(field(&e, "error"), "stale_target");
    }
    assert_eq!(
        guest.state.auth_attempts.load(Ordering::Acquire),
        ssh_before,
        "no SSH attempts should occur on form/oracle/binding/root denials"
    );

    // 9. Stopped target -> probe 200 guest_not_running, list/read 409 stale_target.
    hub.set_target(fix.space_id.clone(), env_id.clone(), TargetInput::Stopped)
        .await
        .unwrap();
    let p_stop = fix
        .bearer
        .call("POST", &format!("{base}/probe"), json!({}), 200)
        .await;
    assert_eq!(field(&p_stop, "state"), "unavailable");
    assert_eq!(field(&p_stop, "reason"), "guest_not_running");
    let (res, reason, ..) = latest_audit_for(&inst, "probe_files");
    assert_eq!(
        (res.as_str(), reason.as_str()),
        ("allowed", "guest_not_running")
    );
    let e = fix
        .bearer
        .call(
            "POST",
            &format!("{base}/read"),
            json!({"binding": binding, "rootId": "work", "pathB64": b64(b"a.bin")}),
            409,
        )
        .await;
    assert_eq!(field(&e, "error"), "stale_target");

    // 10. files: None -> probe 200 files_unavailable; Unverified -> list/read 503 files_unavailable.
    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        guest.running_input_instance(&rand_id(), 1, "start-2", false),
    )
    .await
    .unwrap();
    let p_dis = fix
        .bearer
        .call("POST", &format!("{base}/probe"), json!({}), 200)
        .await;
    assert_eq!(field(&p_dis, "state"), "unavailable");
    assert_eq!(field(&p_dis, "reason"), "files_unavailable");
    let (res, reason, ..) = latest_audit_for(&inst, "probe_files");
    assert_eq!(
        (res.as_str(), reason.as_str()),
        ("allowed", "files_unavailable")
    );

    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        TargetInput::Unverified,
    )
    .await
    .unwrap();
    let e = fix
        .bearer
        .call(
            "POST",
            &format!("{base}/list"),
            json!({"binding": binding, "rootId": "work", "pathB64": ""}),
            503,
        )
        .await;
    assert_eq!(field(&e, "error"), "files_unavailable");

    // 11. Reused host key across changed start_marker is rejected and forces Unverified!
    let restart_inst = rand_id();
    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        guest.running_input_instance(&restart_inst, 1, "start-A", true),
    )
    .await
    .unwrap();
    assert!(
        hub.set_target(
            fix.space_id.clone(),
            env_id.clone(),
            guest.running_input_instance(&restart_inst, 1, "start-B", true),
        )
        .await
        .is_err()
    );
    let p_unv = fix
        .bearer
        .call("POST", &format!("{base}/probe"), json!({}), 200)
        .await;
    assert_eq!(field(&p_unv, "state"), "unavailable");
    assert_eq!(field(&p_unv, "reason"), "files_unavailable");

    hub.shutdown().await.unwrap();
    assert_store_consistent(&inst);
}

#[tokio::test]
async fn ssh_host_key_mismatch_and_greeting_verification_protect_credentials_and_paths() {
    let inst = Installation::new();
    let hub = inst.start();
    let fix = setup_space_and_token(&hub, &inst).await;
    let env_id = rand_id();
    let base = format!("/spaces/{}/environments/{env_id}/files", fix.space_id);

    // Server uses host key A, but Hub expects host key B!
    let actual_host = gen_ed25519();
    let expected_host = gen_ed25519();
    let service_key = gen_ed25519();
    let guest = MockSshGuest::start_with_keys(1000, actual_host, service_key).await;

    let mut roots = BTreeMap::new();
    roots.insert("work".to_owned(), "/home/dev".to_owned());
    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        TargetInput::Running(Box::new(RunningGuest {
            generation: 1,
            instance_id: rand_id(),
            start_marker: Some("start-1".to_owned()),
            address: guest.addr,
            os_user: "dev".to_owned(),
            guest_host_key: expected_host.public_key().clone(),
            service_key: guest.service_key.clone(),
            files: Some(FilePolicy { uid: 1000, roots }),
        })),
    )
    .await
    .unwrap();

    // Probe must fail with 200 unavailable (files_unavailable) WITHOUT ever sending service key auth!
    let p = fix
        .bearer
        .call("POST", &format!("{base}/probe"), json!({}), 200)
        .await;
    assert_eq!(field(&p, "state"), "unavailable");
    assert_eq!(field(&p, "reason"), "files_unavailable");
    assert_eq!(
        guest.state.auth_attempts.load(Ordering::Acquire),
        0,
        "client must close before auth when host key mismatches"
    );

    // Now set real matching host key so we get a valid binding, then test greeting failures.
    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        guest.running_input(1, "start-1", true),
    )
    .await
    .unwrap();
    let binding = fix
        .bearer
        .call("POST", &format!("{base}/probe"), json!({}), 200)
        .await["binding"]
        .clone();

    let reqs_before = guest.state.received_requests.load(Ordering::Acquire);
    for bad_action in [
        MockAction::WrongGreetingUid(9999),
        MockAction::WrongGreetingUid(0),
        MockAction::StderrBeforeGreeting,
        MockAction::NonZeroBeforeGreeting(1),
    ] {
        guest.set_action(bad_action);
        let e = fix
            .bearer
            .call(
                "POST",
                &format!("{base}/read"),
                json!({"binding": binding, "rootId": "work", "pathB64": b64(b"secret.txt")}),
                503,
            )
            .await;
        assert_eq!(field(&e, "error"), "files_unavailable");
    }
    assert_eq!(
        guest.state.received_requests.load(Ordering::Acquire),
        reqs_before,
        "path must NEVER be sent when greeting verification fails"
    );

    // Active target update during in-flight SSH resolves as 409 stale_target.
    let guest_live = MockSshGuest::start(1000).await;
    let guest2 = MockSshGuest::start(1000).await;
    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        guest_live.running_input(1, "start-v1", true),
    )
    .await
    .unwrap();
    let b_v1 = fix
        .bearer
        .call("POST", &format!("{base}/probe"), json!({}), 200)
        .await["binding"]
        .clone();

    let entered = Arc::new(Notify::new());
    let release = ReleaseLatch::new();
    guest_live.set_action(MockAction::StallBeforeGreeting {
        entered: entered.clone(),
        release: release.clone(),
    });
    let bearer_clone = fix.bearer.clone();
    let base_clone = base.clone();
    let b_v1_clone = b_v1.clone();
    let read_task = tokio::spawn(async move {
        bearer_clone
            .call(
                "POST",
                &format!("{base_clone}/read"),
                json!({"binding": b_v1_clone, "rootId": "work", "pathB64": b64(b"a")}),
                409,
            )
            .await
    });
    timeout(Duration::from_secs(5), entered.notified())
        .await
        .unwrap();
    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        guest2.running_input(1, "start-v2", true),
    )
    .await
    .unwrap();
    release.release();
    let err_val = timeout(Duration::from_secs(5), read_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(field(&err_val, "error"), "stale_target");

    hub.shutdown().await.unwrap();
    assert_store_consistent(&inst);
}

#[tokio::test]
async fn completion_boundaries_and_failure_injections_over_real_tcp() {
    let inst = Installation::new();
    let hub = inst.start();
    let guest = MockSshGuest::start(1000).await;

    let fix = setup_space_and_token(&hub, &inst).await;
    let env_id = rand_id();
    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        guest.running_input(1, "start-1", true),
    )
    .await
    .unwrap();

    // Populate boundary sizes: 0, 1, 65535, 65536, 65537, 200_000.
    let sizes = [0usize, 1, 65535, 65536, 65537, 200_000];
    for &sz in &sizes {
        let data: Vec<u8> = (0..sz).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        guest.set_file("work", format!("f_{sz}").as_bytes(), data);
    }
    guest.set_list(
        "work",
        b"",
        br#"{"items":[{"nameB64":"Zl8w","kind":"file","size":"0"},{"nameB64":"Zl8x","kind":"file","size":"1"}]}"#
            .to_vec(),
    );

    let server = LiveServer::start(hub).await;
    let base = format!("/api/spaces/{}/environments/{env_id}/files", fix.space_id);

    // 1. Probe over live TCP returns 200 prepared with X-Content-Type-Options: nosniff.
    let probe_res = raw_http_post(
        server.addr,
        &format!("{base}/probe"),
        &fix.token_secret,
        "{}",
        &[],
    )
    .await
    .unwrap();
    assert_eq!(probe_res.status, 200);
    assert_eq!(probe_res.headers["x-content-type-options"], vec!["nosniff"]);
    let probe_val: Value = serde_json::from_slice(&probe_res.body).unwrap();
    let binding = probe_val["binding"].clone();

    // 2. Exact byte-for-byte reads at all boundary sizes, with Range ignored.
    let rows_before_step2 = wait_audit_settled(&inst).await;
    for &sz in &sizes {
        let expected: Vec<u8> = (0..sz).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let req_json = json!({
            "binding": binding,
            "rootId": "work",
            "pathB64": b64(format!("f_{sz}").as_bytes()),
        })
        .to_string();
        let res = raw_http_post(
            server.addr,
            &format!("{base}/read"),
            &fix.token_secret,
            &req_json,
            &[("Range", "bytes=0-0")],
        )
        .await
        .unwrap();
        assert_eq!(res.status, 200, "size {sz}");
        assert_eq!(
            res.headers["content-type"],
            vec!["application/octet-stream"]
        );
        assert_eq!(res.headers["content-length"], vec![sz.to_string()]);
        assert_eq!(res.headers["content-disposition"], vec!["attachment"]);
        assert_eq!(res.headers["x-content-type-options"], vec!["nosniff"]);
        assert_eq!(res.headers["cache-control"], vec!["no-store"]);
        assert_eq!(res.headers["connection"], vec!["close"]);
        assert!(!res.headers.contains_key("transfer-encoding"));
        assert_eq!(res.body, expected, "exact bytes mismatch for size {sz}");
    }

    let delta_step2 = wait_audit_closes(&inst, rows_before_step2, sizes.len()).await;
    assert_eq!(
        delta_step2
            .iter()
            .filter(|r| r.0 == "confirmed" && r.1 == "allowed")
            .count(),
        sizes.len(),
        "every boundary read must emit confirmed(allowed)"
    );
    assert_eq!(
        delta_step2
            .iter()
            .filter(|r| r.0 == "stop" && r.2 == "completed")
            .count(),
        sizes.len(),
        "every boundary read must record stop(completed)"
    );
    assert_eq!(
        delta_step2
            .iter()
            .filter(|r| r.0 == "close" && r.2 == "completed")
            .count(),
        sizes.len(),
        "every boundary read must record close(completed)"
    );

    // 3. List valid & unsorted rejected with 502.
    let list_json = json!({"binding": binding, "rootId": "work", "pathB64": ""}).to_string();
    let list_res = raw_http_post(
        server.addr,
        &format!("{base}/list"),
        &fix.token_secret,
        &list_json,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(list_res.status, 200);
    assert_eq!(list_res.headers["content-type"], vec!["application/json"]);
    assert!(!list_res.headers.contains_key("content-disposition"));
    assert_eq!(list_res.headers["connection"], vec!["close"]);
    assert_eq!(
        list_res.headers["content-length"],
        vec![list_res.body.len().to_string()]
    );

    guest.set_action(MockAction::MalformedListUnsorted);
    let bad_list = raw_http_post(
        server.addr,
        &format!("{base}/list"),
        &fix.token_secret,
        &list_json,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(bad_list.status, 502);
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_list.body).unwrap()["error"],
        "source_failed"
    );

    // 4. Domain errors require clean close; crash after error frame -> 502.
    //    `directory_too_large` is valid ONLY on `/list` (502 on `/read`), and
    //    guest `invalid_request` is always rejected fail-closed as 502.
    for (code, expected_status) in [
        ("path_not_found", 404u16),
        ("path_forbidden", 403),
        ("unsupported_path", 422),
        ("source_changed", 409),
    ] {
        guest.set_action(MockAction::DomainError {
            code,
            crash_after: false,
        });
        let r = raw_http_post(
            server.addr,
            &format!("{base}/read"),
            &fix.token_secret,
            &json!({"binding": binding, "rootId": "work", "pathB64": b64(b"f_1")}).to_string(),
            &[],
        )
        .await
        .unwrap();
        assert_eq!(r.status, expected_status, "domain {code}");
        assert_eq!(
            serde_json::from_slice::<Value>(&r.body).unwrap()["error"],
            code
        );

        guest.set_action(MockAction::DomainError {
            code,
            crash_after: true,
        });
        let r_crash = raw_http_post(
            server.addr,
            &format!("{base}/read"),
            &fix.token_secret,
            &json!({"binding": binding, "rootId": "work", "pathB64": b64(b"f_1")}).to_string(),
            &[],
        )
        .await
        .unwrap();
        assert_eq!(r_crash.status, 502, "crash after {code} must be 502");
    }

    guest.set_action(MockAction::DomainError {
        code: "directory_too_large",
        crash_after: false,
    });
    let list_dtl = raw_http_post(
        server.addr,
        &format!("{base}/list"),
        &fix.token_secret,
        &list_json,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(list_dtl.status, 422);
    assert_eq!(
        serde_json::from_slice::<Value>(&list_dtl.body).unwrap()["error"],
        "directory_too_large"
    );
    let read_dtl = raw_http_post(
        server.addr,
        &format!("{base}/read"),
        &fix.token_secret,
        &json!({"binding": binding, "rootId": "work", "pathB64": b64(b"f_1")}).to_string(),
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        read_dtl.status, 502,
        "directory_too_large on /read must map fail-closed to 502"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&read_dtl.body).unwrap()["error"],
        "source_failed"
    );

    guest.set_action(MockAction::DomainError {
        code: "invalid_request",
        crash_after: false,
    });
    for (op, body) in [
        ("list", list_json.clone()),
        (
            "read",
            json!({"binding": binding, "rootId": "work", "pathB64": b64(b"f_1")}).to_string(),
        ),
    ] {
        let r_inv = raw_http_post(
            server.addr,
            &format!("{base}/{op}"),
            &fix.token_secret,
            &body,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(
            r_inv.status, 502,
            "guest invalid_request on /{op} must map fail-closed to 502"
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&r_inv.body).unwrap()["error"],
            "source_failed"
        );
    }

    // 5. Small & empty files (N = 0 and N = 65536): EVERY failure before server CLOSE -> 502, NEVER 200!
    for sz in [0usize, 65536] {
        let req_json = json!({
            "binding": binding,
            "rootId": "work",
            "pathB64": b64(format!("f_{sz}").as_bytes()),
        })
        .to_string();
        for fail in [
            MockAction::NonZeroExitAfterData(1),
            MockAction::MissingExitStatus,
            MockAction::StderrAfterData { after_prefix: None },
            MockAction::ExtraByteAfterData,
            MockAction::DropBeforeCloseEofFirst { after_prefix: None },
            MockAction::DropBeforeCloseExitFirst { after_prefix: None },
        ] {
            guest.set_action(fail);
            let res = raw_http_post(
                server.addr,
                &format!("{base}/read"),
                &fix.token_secret,
                &req_json,
                &[],
            )
            .await
            .unwrap();
            assert_eq!(
                res.status, 502,
                "size {sz} failure must return 502, never 200"
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&res.body).unwrap()["error"],
                "source_failed"
            );
        }
    }

    // 6. Large file (N = 200_000 > 65536): drop at N-1, after N before exit, and after EOF+exit=0
    //    BEFORE server CLOSE (in BOTH orders!) must hold & discard the 65536-byte tail and cut TCP!
    let big_expected: Vec<u8> = (0..200_000usize)
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let expected_big_prefix = 200_000 - 65_536;
    let big_req = json!({
        "binding": binding,
        "rootId": "work",
        "pathB64": b64(b"f_200000"),
    })
    .to_string();
    let raw_big_req = format!(
        "POST {base}/read HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_req}",
        fix.token_secret,
        big_req.len()
    );
    let rows_before_step6 = wait_audit_settled(&inst).await;
    let confirmed_before = audit_rows(&inst)
        .iter()
        .filter(|r| r.0 == "confirmed")
        .count();

    // Synchronize the 4 TCP-drop cuts with prefix arrival using a lost-wakeup-proof ReleaseLatch.
    for make_cut in [
        |n: ReleaseLatch| MockAction::DropAtNMinusOne {
            after_prefix: Some(n),
        },
        |n: ReleaseLatch| MockAction::DropAfterAllBytesBeforeExit {
            after_prefix: Some(n),
        },
        |n: ReleaseLatch| MockAction::DropBeforeCloseEofFirst {
            after_prefix: Some(n),
        },
        |n: ReleaseLatch| MockAction::DropBeforeCloseExitFirst {
            after_prefix: Some(n),
        },
        |n: ReleaseLatch| MockAction::StderrAfterData {
            after_prefix: Some(n),
        },
    ] {
        let release_cut = ReleaseLatch::new();
        guest.set_action(make_cut(release_cut.clone()));
        let (prefix_tx, prefix_rx) = oneshot::channel();
        let req_task = tokio::spawn({
            let addr = server.addr;
            let raw = raw_big_req.clone();
            async move { raw_http_post_wait_prefix(addr, raw, expected_big_prefix, prefix_tx).await }
        });
        timeout(Duration::from_secs(5), prefix_rx)
            .await
            .unwrap()
            .unwrap();
        release_cut.release();
        let res = timeout(Duration::from_secs(5), req_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(res.status, 200);
        assert_eq!(res.headers["content-length"], vec!["200000"]);
        assert_eq!(
            res.body.len(),
            expected_big_prefix,
            "post-commit large read failure must deliver exact prefix and discard 64 KiB tail"
        );
        assert_eq!(res.body.as_slice(), &big_expected[..expected_big_prefix]);
    }

    for fail in [
        MockAction::NonZeroExitAfterData(2),
        MockAction::ExtraByteAfterData,
    ] {
        guest.set_action(fail);
        let res = raw_http_post(
            server.addr,
            &format!("{base}/read"),
            &fix.token_secret,
            &big_req,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(res.status, 200);
        assert_eq!(res.headers["content-length"], vec!["200000"]);
        assert!(
            res.body.len() <= expected_big_prefix,
            "tail must be held and discarded (got {} of 200000)",
            res.body.len()
        );
    }

    let delta_step6 = wait_audit_closes(&inst, rows_before_step6, 7).await;
    assert_eq!(
        delta_step6.iter().filter(|r| r.0 == "confirmed").count(),
        0,
        "unconfirmed large-file failures must NEVER emit confirmed"
    );
    assert_eq!(
        delta_step6
            .iter()
            .filter(|r| r.0 == "stop" && r.2 == "source_failed")
            .count(),
        7,
        "all 7 post-commit large-file failures must record stop(source_failed)"
    );
    assert_eq!(
        delta_step6
            .iter()
            .filter(|r| r.0 == "close" && r.2 == "source_failed")
            .count(),
        7,
        "all 7 post-commit large-file failures must record close(source_failed)"
    );
    assert_eq!(
        delta_step6.iter().filter(|r| r.2 == "cancelled").count(),
        0,
        "post-commit large-file failures must not be masked as cancelled"
    );

    // Confirm same file succeeds when server sends CLOSE.
    guest.set_action(MockAction::Normal);
    let rows_before_ok = wait_audit_settled(&inst).await;
    let ok_res = raw_http_post(
        server.addr,
        &format!("{base}/read"),
        &fix.token_secret,
        &big_req,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(ok_res.status, 200);
    assert_eq!(ok_res.body.len(), 200_000);
    let _ = wait_audit_closes(&inst, rows_before_ok, 1).await;
    let confirmed_final = audit_rows(&inst)
        .iter()
        .filter(|r| r.0 == "confirmed")
        .count();
    assert_eq!(confirmed_final, confirmed_before + 1);

    server.shutdown().await.unwrap();
    assert_store_consistent(&inst);
}

#[tokio::test]
async fn capacity_kex_cancel_revocation_m1_m2_and_targeted_isolation() {
    let inst = Installation::new();
    let hub = inst.start();
    let guest = MockSshGuest::start(1000).await;
    let payload: Vec<u8> = (0..180_000).map(|i| (i & 0xFF) as u8).collect();
    guest.set_file("work", b"big.bin", payload.clone());
    guest.set_list(
        "work",
        b"",
        br#"{"items":[{"nameB64":"YmlnLmJpbg","kind":"file","size":"180000"}]}"#.to_vec(),
    );

    let fix = setup_space_and_token(&hub, &inst).await;
    let tok2 = fix.admin.issue(&fix.space_val, "second-cli").await;
    let token2_secret = field(&tok2, "token").to_owned();
    let other_space = fix.admin.team("Other").await;

    // Add alice to the shared space for M1 -> M2 membership re-admission test.
    let inv = fix.admin.invite(&fix.space_id, "alice", 1).await;
    let alice_pass = secret();
    Client::new(&hub)
        .create(
            "/invitations/accept",
            json!({"token": invite_code(&inv), "password": alice_pass}),
        )
        .await;
    let alice = Client::new(&hub).login("alice", &alice_pass).await;
    let alice_space = alice.get(&format!("/spaces/{}", fix.space_id)).await;
    let alice_m1 = field(&alice_space, "membershipId").to_owned();

    let env_id = rand_id();
    let foreign_env = rand_id();
    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        guest.running_input(1, "start-1", true),
    )
    .await
    .unwrap();
    hub.set_target(
        other_space.clone(),
        foreign_env.clone(),
        guest.running_input_instance(&rand_id(), 1, "start-o", true),
    )
    .await
    .unwrap();

    let server = LiveServer::start(hub).await;
    let base = format!("/api/spaces/{}/environments/{env_id}/files", fix.space_id);
    let probe_res = raw_http_post(
        server.addr,
        &format!("{base}/probe"),
        &fix.token_secret,
        "{}",
        &[],
    )
    .await
    .unwrap();
    let binding = serde_json::from_slice::<Value>(&probe_res.body).unwrap()["binding"].clone();

    // 1. Hold 8 file slots simultaneously -> 9th request returns 503 BEFORE target lookup (no oracle),
    //    while stale session membership STILL returns 404 (step 5 before step 6).
    let entered = Arc::new(Notify::new());
    let release = ReleaseLatch::new();
    guest.set_action(MockAction::StallBeforeGreeting {
        entered: entered.clone(),
        release: release.clone(),
    });
    let mut holders = Vec::new();
    for _ in 0..8 {
        let addr = server.addr;
        let path = format!("{base}/probe");
        let tok = fix.token_secret.clone();
        holders.push(tokio::spawn(async move {
            raw_http_post(addr, &path, &tok, "{}", &[]).await
        }));
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while guest.state.exec_commands.lock().unwrap().len() < 9 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "8 holders did not enter"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let ssh_count_at_full = guest.state.auth_attempts.load(Ordering::Acquire);
    for check_env in [env_id.clone(), rand_id(), foreign_env.clone()] {
        let r = raw_http_post(
            server.addr,
            &format!(
                "/api/spaces/{}/environments/{check_env}/files/probe",
                fix.space_id
            ),
            &fix.token_secret,
            "{}",
            &[],
        )
        .await
        .unwrap();
        assert_eq!(
            r.status, 503,
            "9th request must be 503 without target oracle"
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&r.body).unwrap()["error"],
            "unavailable"
        );
    }
    assert_eq!(
        guest.state.auth_attempts.load(Ordering::Acquire),
        ssh_count_at_full,
        "9th request must not start SSH"
    );

    // Stale session membershipId STILL returns 404 even when all 8 file slots are occupied!
    let stale_err = alice
        .call(
            "POST",
            &format!("/spaces/{}/environments/{env_id}/files/probe", fix.space_id),
            json!({"membershipId": rand_id()}),
            404,
        )
        .await;
    assert_eq!(field(&stale_err, "error"), "not_found");

    // Release all 8 slots.
    release.release();
    for h in holders {
        let _ = timeout(Duration::from_secs(5), h).await.unwrap().unwrap();
    }
    let _ = wait_audit_settled(&inst).await;

    // 2. Cancellation during SSH KEX frees slot cleanly when token is revoked!
    guest.state.stall_before_kex.store(true, Ordering::Release);
    let kex_tok = fix.admin.issue(&fix.space_val, "kex-tok").await;
    let kex_tok_id = id(&kex_tok).to_owned();
    let kex_secret = field(&kex_tok, "token").to_owned();
    let kex_task = tokio::spawn({
        let addr = server.addr;
        let path = format!("{base}/probe");
        async move { raw_http_post(addr, &path, &kex_secret, "{}", &[]).await }
    });
    timeout(Duration::from_secs(5), guest.state.kex_entered.notified())
        .await
        .unwrap();
    fix.admin.delete(&format!("/me/tokens/{kex_tok_id}")).await;
    let kex_res = timeout(Duration::from_secs(5), kex_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(kex_res.status, 401);
    guest.state.stall_before_kex.store(false, Ordering::Release);
    guest.state.kex_release.notify_waiters();
    let _ = wait_audit_settled(&inst).await;

    // 3. Revocation at FirstWritePause (0 OS bytes sent!) on BOTH `list` and `read`!
    guest.set_action(MockAction::Normal);
    for (op, req_json) in [
        (
            "list",
            json!({"binding": binding, "rootId": "work", "pathB64": ""}).to_string(),
        ),
        (
            "read",
            json!({"binding": binding, "rootId": "work", "pathB64": b64(b"big.bin")}).to_string(),
        ),
    ] {
        let tok = fix
            .admin
            .issue(&fix.space_val, &format!("pause-{op}"))
            .await;
        let tok_id = id(&tok).to_owned();
        let tok_secret = field(&tok, "token").to_owned();

        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        set_next_first_write_pause(
            server.addr,
            FirstWritePause {
                entered: entered_tx,
                release: release_rx,
            },
        );

        let addr = server.addr;
        let path = format!("{base}/{op}");
        let client_task = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nAuthorization: Bearer {tok_secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_json}",
                req_json.len()
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            let _ = stream.read_to_end(&mut raw).await;
            raw
        });

        timeout(Duration::from_secs(5), entered_rx)
            .await
            .unwrap()
            .unwrap();
        // Revoke while paused BEFORE the very first OS socket write!
        fix.admin.delete(&format!("/me/tokens/{tok_id}")).await;
        let _ = release_tx.send(());
        let received = timeout(Duration::from_secs(5), client_task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            received.is_empty(),
            "revocation before first write on {op} must deliver 0 bytes (got {})",
            received.len()
        );
    }

    // 4. Revocation while 64 KiB tail is held + targeted isolation (token2 completes unaffected!).
    let tail_entered = Arc::new(Notify::new());
    let tail_release = ReleaseLatch::new();
    guest.set_action(MockAction::PauseBeforeClose {
        entered: tail_entered.clone(),
        release: tail_release.clone(),
    });
    let big_req = json!({
        "binding": binding,
        "rootId": "work",
        "pathB64": b64(b"big.bin"),
    })
    .to_string();
    let expected_prefix = payload.len() - 65_536;
    let raw_read = |tok: &str| {
        format!(
            "POST {base}/read HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_req}",
            big_req.len()
        )
    };

    let (r1_tx, r1_rx) = oneshot::channel();
    let revoked_read = tokio::spawn({
        let addr = server.addr;
        let req = raw_read(&fix.token_secret);
        async move { raw_http_post_wait_prefix(addr, req, expected_prefix, r1_tx).await }
    });
    timeout(Duration::from_secs(5), tail_entered.notified())
        .await
        .unwrap();
    timeout(Duration::from_secs(5), r1_rx)
        .await
        .unwrap()
        .unwrap();

    let (r2_tx, r2_rx) = oneshot::channel();
    let kept_read = tokio::spawn({
        let addr = server.addr;
        let req = raw_read(&token2_secret);
        async move { raw_http_post_wait_prefix(addr, req, expected_prefix, r2_tx).await }
    });
    timeout(Duration::from_secs(5), tail_entered.notified())
        .await
        .unwrap();
    timeout(Duration::from_secs(5), r2_rx)
        .await
        .unwrap()
        .unwrap();

    // Revoke ONLY token1 while both hold their 64 KiB tails.
    fix.admin
        .delete(&format!("/me/tokens/{}", fix.token_id))
        .await;
    let r1 = timeout(Duration::from_secs(5), revoked_read)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(r1.status, 200);
    assert_eq!(
        r1.headers["content-length"],
        vec![payload.len().to_string()]
    );
    assert_eq!(
        r1.body.len(),
        expected_prefix,
        "revoked token1 must deliver exact prefix and discard held 64 KiB tail"
    );
    assert_eq!(r1.body.as_slice(), &payload[..expected_prefix]);

    // Release tail -> token2 completes byte-for-byte!
    tail_release.release();
    let r2 = timeout(Duration::from_secs(5), kept_read)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(r2.status, 200);
    assert_eq!(r2.body, payload);

    // 5. M1 -> M2 pre-commit barrier: revoke alice's membership M1 and re-add alice (M2) while
    //    her SSH request is in flight -> MUST return 404 (not 409!) and preserve M1 in audit!
    let m1_entered = Arc::new(Notify::new());
    let m1_release = ReleaseLatch::new();
    guest.set_action(MockAction::PauseAfterRequest {
        entered: m1_entered.clone(),
        release: m1_release.clone(),
    });
    let alice_req = tokio::spawn({
        let alice = alice.clone();
        let space_id = fix.space_id.clone();
        let env_id = env_id.clone();
        let binding = binding.clone();
        let alice_m1 = alice_m1.clone();
        async move {
            alice
                .call(
                    "POST",
                    &format!("/spaces/{space_id}/environments/{env_id}/files/list"),
                    json!({
                        "membershipId": alice_m1,
                        "binding": binding,
                        "rootId": "work",
                        "pathB64": ""
                    }),
                    404,
                )
                .await
        }
    });
    timeout(Duration::from_secs(5), m1_entered.notified())
        .await
        .unwrap();
    // Remove alice's M1 membership and re-add alice -> creates new membership M2.
    fix.admin
        .delete(&format!(
            "/admin/spaces/{}/members/{alice_m1}",
            fix.space_id
        ))
        .await;
    let rev = fix.admin.access(&fix.space_id).await["revision"]
        .as_u64()
        .unwrap();
    let readded = fix
        .admin
        .create(
            &format!("/admin/spaces/{}/members", fix.space_id),
            json!({"login": "alice", "revision": rev}),
        )
        .await;
    let alice_m2 = field(&readded, "membershipId").to_owned();
    assert_ne!(alice_m1, alice_m2);

    m1_release.release();
    let alice_err = timeout(Duration::from_secs(5), alice_req)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(field(&alice_err, "error"), "not_found");
    let (res, reason, _, _, subj, grant) = latest_audit_for(&inst, "list_files");
    assert_eq!((res.as_str(), reason.as_str()), ("denied", "not_found"));
    assert_eq!(subj.as_deref(), Some(field(&binding, "bindingId")));
    assert_eq!(grant.as_deref(), Some(alice_m1.as_str()));

    server.shutdown().await.unwrap();
    assert_store_consistent(&inst);
}

#[tokio::test]
async fn shutdown_drains_active_ssh_and_maintain_sqlite_failure_latches_shutdown_error() {
    // Part A: Active SSH transfer during Hub shutdown drains cleanly and records single stop + close.
    let inst = Installation::new();
    let hub = inst.start();
    let guest = MockSshGuest::start(1000).await;
    let big: Vec<u8> = vec![0xAB; 180_000];
    guest.set_file("work", b"big.bin", big);

    let fix = setup_space_and_token(&hub, &inst).await;
    let env_id = rand_id();
    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        guest.running_input(1, "start-1", true),
    )
    .await
    .unwrap();

    let server = LiveServer::start(hub).await;
    let base = format!("/api/spaces/{}/environments/{env_id}/files", fix.space_id);
    let probe_res = raw_http_post(
        server.addr,
        &format!("{base}/probe"),
        &fix.token_secret,
        "{}",
        &[],
    )
    .await
    .unwrap();
    let binding = serde_json::from_slice::<Value>(&probe_res.body).unwrap()["binding"].clone();

    let entered = Arc::new(Notify::new());
    let release = ReleaseLatch::new();
    guest.set_action(MockAction::PauseBeforeClose {
        entered: entered.clone(),
        release: release.clone(),
    });
    let (shut_tx, shut_rx) = oneshot::channel();
    let expected_shut_prefix = 180_000 - 65_536;
    let shut_body = json!({
        "binding": binding,
        "rootId": "work",
        "pathB64": b64(b"big.bin"),
    })
    .to_string();
    let shut_req = format!(
        "POST {base}/read HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{shut_body}",
        fix.token_secret,
        shut_body.len()
    );
    let active_req = tokio::spawn({
        let addr = server.addr;
        async move { raw_http_post_wait_prefix(addr, shut_req, expected_shut_prefix, shut_tx).await }
    });
    timeout(Duration::from_secs(5), entered.notified())
        .await
        .unwrap();
    timeout(Duration::from_secs(5), shut_rx)
        .await
        .unwrap()
        .unwrap();

    let confirmed_before = audit_rows(&inst)
        .iter()
        .filter(|r| r.0 == "confirmed")
        .count();

    server.shutdown().await.unwrap();
    release.release();
    let r_shut = timeout(Duration::from_secs(5), active_req)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(r_shut.status, 200);
    assert_eq!(r_shut.body.len(), expected_shut_prefix);

    let rows = audit_rows(&inst);
    let confirmed_after = rows.iter().filter(|r| r.0 == "confirmed").count();
    assert_eq!(
        confirmed_before, confirmed_after,
        "shutdown during tail hold must not emit confirmed"
    );
    assert_eq!(
        rows.iter()
            .filter(|r| r.0 == "stop" && r.2 == "shutdown")
            .count(),
        1
    );
    assert_eq!(
        rows.iter()
            .filter(|r| r.0 == "close" && r.2 == "shutdown")
            .count(),
        1
    );
    assert_store_consistent(&inst);

    // Part B: SQLite failure inside Owner::maintain() during stopping latches and fails Hub::shutdown()
    // even after the trigger is dropped prior to calling Hub::shutdown().
    let inst2 = Installation::new();
    let hub2 = inst2.start();
    let guest2 = MockSshGuest::start(1000).await;
    let fix2 = setup_space_and_token(&hub2, &inst2).await;
    let env2 = rand_id();
    hub2.set_target(
        fix2.space_id.clone(),
        env2.clone(),
        guest2.running_input(1, "start-1", true),
    )
    .await
    .unwrap();
    let entered2 = Arc::new(Notify::new());
    let release2 = ReleaseLatch::new();
    guest2.set_action(MockAction::StallBeforeGreeting {
        entered: entered2.clone(),
        release: release2.clone(),
    });
    let in_flight = tokio::spawn({
        let bearer2 = fix2.bearer.clone();
        let path = format!("/spaces/{}/environments/{env2}/files/probe", fix2.space_id);
        async move {
            bearer2
                .app
                .clone()
                .oneshot(bearer2.request("POST", &path, json!({})))
                .await
        }
    });
    timeout(Duration::from_secs(5), entered2.notified())
        .await
        .unwrap();

    // Inject a SQLite trigger that aborts any INSERT of action='stop' or 'close' into access_events.
    let db2_path = inst2.root.path().join("data/hub.sqlite3");
    {
        let db = rusqlite::Connection::open(&db2_path).unwrap();
        db.execute_batch(
            "CREATE TRIGGER fail_shutdown_audit BEFORE INSERT ON access_events
             WHEN NEW.action IN ('stop', 'close')
             BEGIN SELECT RAISE(ABORT, 'injected audit write failure'); END;",
        )
        .unwrap();
    }

    hub2.stop();
    release2.release();
    let _ = timeout(Duration::from_secs(5), in_flight).await.unwrap();
    hub2.wait_ssh_drained().await;
    // Wait strictly until Owner::maintain() has ALREADY executed `record_cleanup()`,
    // hit the trigger, and latched `shutdown_audit_failed` (zero TOCTOU with DROP TRIGGER).
    let wait_latch = tokio::time::Instant::now() + Duration::from_secs(5);
    while !hub2.shutdown_audit_latched() {
        assert!(
            tokio::time::Instant::now() < wait_latch,
            "Owner::maintain() did not latch shutdown_audit_failed during stopping"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Drop the trigger BEFORE calling Hub::shutdown() so only the latch set inside
    // Owner::maintain() can cause Hub::shutdown() to return Err.
    {
        let db = rusqlite::Connection::open(&db2_path).unwrap();
        db.execute_batch("DROP TRIGGER fail_shutdown_audit;")
            .unwrap();
    }
    let shutdown_res = hub2.shutdown().await;
    assert!(
        shutdown_res.is_err(),
        "Hub::shutdown() MUST return Err when Owner::maintain() fails writing audit during stopping"
    );
    assert_store_consistent(&inst2);
}

#[tokio::test]
async fn pre_commit_source_timeout_and_slow_success_enforce_30s_and_70s_budgets() {
    let inst = Installation::new();
    let hub = inst.start();
    let guest = MockSshGuest::start(1000).await;
    let big_payload: Vec<u8> = (0..200_000).map(|i| (i & 0xFF) as u8).collect();
    guest.set_file("work", b"small.bin", b"ok-bytes".to_vec());
    guest.set_file("work", b"big.bin", big_payload.clone());
    guest.set_list("work", b"", br#"{"items":[]}"#.to_vec());

    let fix = setup_space_and_token(&hub, &inst).await;
    let env_id = rand_id();
    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        guest.running_input(1, "start-1", true),
    )
    .await
    .unwrap();

    let hub_access = hub.access.clone();
    let server = LiveServer::start(hub).await;
    let base = format!("/api/spaces/{}/environments/{env_id}/files", fix.space_id);
    let probe_res = raw_http_post(
        server.addr,
        &format!("{base}/probe"),
        &fix.token_secret,
        "{}",
        &[],
    )
    .await
    .unwrap();
    assert_eq!(probe_res.status, 200);
    let binding = serde_json::from_slice::<Value>(&probe_res.body).unwrap()["binding"].clone();
    let read_body =
        json!({"binding": binding, "rootId": "work", "pathB64": b64(b"small.bin")}).to_string();
    let list_body = json!({"binding": binding, "rootId": "work", "pathB64": ""}).to_string();

    async fn advance_virtual(dur: Duration) {
        tokio::time::pause();
        tokio::time::advance(dur).await;
        tokio::task::yield_now().await;
        tokio::time::resume();
    }

    // 1. 30s SSH open timeout during KEX stall -> read/list 504 source_timeout, probe 200 files_unavailable.
    guest.state.stall_before_kex.store(true, Ordering::Release);
    for (op, body, expected_status) in [
        ("read", read_body.clone(), 504u16),
        ("list", list_body.clone(), 504u16),
        ("probe", "{}".to_owned(), 200u16),
    ] {
        let addr = server.addr;
        let path = format!("{base}/{op}");
        let tok = fix.token_secret.clone();
        let req = tokio::spawn(async move { raw_http_post(addr, &path, &tok, &body, &[]).await });
        timeout(Duration::from_secs(5), guest.state.kex_entered.notified())
            .await
            .unwrap();
        advance_virtual(Duration::from_secs(31)).await;
        let res = timeout(Duration::from_secs(5), req)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(res.status, expected_status, "KEX timeout on {op}");
        let val: Value = serde_json::from_slice(&res.body).unwrap();
        if op == "probe" {
            assert_eq!(val["state"], "unavailable");
            assert_eq!(val["reason"], "files_unavailable");
        } else {
            assert_eq!(val["error"], "source_timeout");
        }
    }
    guest.state.stall_before_kex.store(false, Ordering::Release);
    guest.state.kex_release.notify_waiters();

    // 2. 30s step progress timeout after greeting -> 504 source_timeout.
    let e_step = Arc::new(Notify::new());
    let r_step_rel = ReleaseLatch::new();
    guest.set_action(MockAction::PauseAfterRequest {
        entered: e_step.clone(),
        release: r_step_rel.clone(),
    });
    let step_task = tokio::spawn({
        let addr = server.addr;
        let path = format!("{base}/read");
        let tok = fix.token_secret.clone();
        let body = read_body.clone();
        async move { raw_http_post(addr, &path, &tok, &body, &[]).await }
    });
    timeout(Duration::from_secs(5), e_step.notified())
        .await
        .unwrap();
    advance_virtual(Duration::from_secs(31)).await;
    let r_step = timeout(Duration::from_secs(5), step_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    r_step_rel.release();
    assert_eq!(r_step.status, 504);
    assert_eq!(
        serde_json::from_slice::<Value>(&r_step.body).unwrap()["error"],
        "source_timeout"
    );

    // 3. Slow success under 70s cumulative budget (25s before greeting + 25s before close = 50s) -> 200 OK!
    let (e1, r1) = (Arc::new(Notify::new()), ReleaseLatch::new());
    let (e2, r2) = (Arc::new(Notify::new()), ReleaseLatch::new());
    guest.set_action(MockAction::StepBarriers {
        before_greeting: Some((e1.clone(), r1.clone())),
        after_request: None,
        before_close: Some((e2.clone(), r2.clone())),
    });
    let slow_ok_task = tokio::spawn({
        let addr = server.addr;
        let path = format!("{base}/read");
        let tok = fix.token_secret.clone();
        let body = read_body.clone();
        async move { raw_http_post(addr, &path, &tok, &body, &[]).await }
    });
    timeout(Duration::from_secs(5), e1.notified())
        .await
        .unwrap();
    advance_virtual(Duration::from_secs(25)).await;
    r1.release();
    timeout(Duration::from_secs(5), e2.notified())
        .await
        .unwrap();
    advance_virtual(Duration::from_secs(25)).await;
    r2.release();
    let r_slow_ok = timeout(Duration::from_secs(5), slow_ok_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(r_slow_ok.status, 200);
    assert_eq!(r_slow_ok.body, b"ok-bytes");

    // 4. Exceeding 70s cumulative pre-commit budget while every individual step < 30s (25s + 25s + 21s = 71s) -> 504!
    let (e1, r1) = (Arc::new(Notify::new()), ReleaseLatch::new());
    let (e2, r2) = (Arc::new(Notify::new()), ReleaseLatch::new());
    let (e3, r3) = (Arc::new(Notify::new()), ReleaseLatch::new());
    guest.set_action(MockAction::StepBarriers {
        before_greeting: Some((e1.clone(), r1.clone())),
        after_request: Some((e2.clone(), r2.clone())),
        before_close: Some((e3.clone(), r3.clone())),
    });
    let over_70_task = tokio::spawn({
        let addr = server.addr;
        let path = format!("{base}/read");
        let tok = fix.token_secret.clone();
        let body = read_body.clone();
        async move { raw_http_post(addr, &path, &tok, &body, &[]).await }
    });
    timeout(Duration::from_secs(5), e1.notified())
        .await
        .unwrap();
    advance_virtual(Duration::from_secs(25)).await;
    r1.release();
    timeout(Duration::from_secs(5), e2.notified())
        .await
        .unwrap();
    advance_virtual(Duration::from_secs(25)).await;
    r2.release();
    timeout(Duration::from_secs(5), e3.notified())
        .await
        .unwrap();
    advance_virtual(Duration::from_secs(21)).await;
    let r_70s = timeout(Duration::from_secs(5), over_70_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    r3.release();
    assert_eq!(r_70s.status, 504);
    assert_eq!(
        serde_json::from_slice::<Value>(&r_70s.body).unwrap()["error"],
        "source_timeout"
    );

    // 5. Post-commit 30s SSH progress timeout on streamed read (N = 200_000 > 65536):
    //    holds & discards the 64 KiB tail, records stop/close(source_timeout), and emits no confirmed!
    let rows_before_step5 = wait_audit_settled(&inst).await;
    let (e_post, r_post) = (Arc::new(Notify::new()), ReleaseLatch::new());
    let (prefix_tx, prefix_rx) = oneshot::channel();
    guest.set_action(MockAction::PauseBeforeClose {
        entered: e_post.clone(),
        release: r_post.clone(),
    });
    let big_read_body =
        json!({"binding": binding, "rootId": "work", "pathB64": b64(b"big.bin")}).to_string();
    let prefix_len = big_payload.len() - 65_536;
    let raw_big_req = format!(
        "POST {base}/read HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_read_body}",
        fix.token_secret,
        big_read_body.len()
    );
    let post_to_task = tokio::spawn({
        let addr = server.addr;
        async move { raw_http_post_wait_prefix(addr, raw_big_req, prefix_len, prefix_tx).await }
    });
    timeout(Duration::from_secs(5), e_post.notified())
        .await
        .unwrap();
    timeout(Duration::from_secs(5), prefix_rx)
        .await
        .unwrap()
        .unwrap();
    // Advance virtual time in 1s increments so the pump deterministically drains the
    // 64 KiB tail into `tail_buf` and hits `wait_confirmed_close`'s 30s timeout without sleeps.
    tokio::time::pause();
    let mut virtual_secs = 0u64;
    while !post_to_task.is_finished() && virtual_secs < 35 {
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        virtual_secs += 1;
    }
    tokio::time::resume();
    assert!(
        (29..=34).contains(&virtual_secs),
        "expected ~30s post-commit timeout, got {virtual_secs}s"
    );
    let r_post_to = timeout(Duration::from_secs(5), post_to_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    r_post.release();
    assert_eq!(r_post_to.status, 200);
    assert_eq!(
        r_post_to.headers["content-length"],
        vec![big_payload.len().to_string()]
    );
    assert_eq!(
        r_post_to.body.len(),
        prefix_len,
        "post-commit 30s timeout must deliver exact prefix and discard held 64 KiB tail"
    );
    assert_eq!(r_post_to.body.as_slice(), &big_payload[..prefix_len]);
    let delta_step5 = wait_audit_closes(&inst, rows_before_step5, 1).await;
    assert_eq!(delta_step5.iter().filter(|r| r.0 == "confirmed").count(), 0);
    assert_eq!(
        delta_step5
            .iter()
            .filter(|r| r.0 == "stop" && r.2 == "source_timeout")
            .count(),
        1
    );
    assert_eq!(
        delta_step5
            .iter()
            .filter(|r| r.0 == "close" && r.2 == "source_timeout")
            .count(),
        1
    );

    // 6. open_deadline expiring while PendingChannel::activate_until runs inside Owner must
    //    rollback `open` cleanly, return 504 source_timeout, latch stop/close as `source_timeout`
    //    (not `cancelled`), and emit zero spurious `open (denied, not_found)` rows.
    guest.set_action(MockAction::Normal);
    let rows_before_step6 = wait_audit_settled(&inst).await;
    let (open_ready_tx, open_ready_rx) = oneshot::channel::<()>();
    let (open_resume_tx, open_resume_rx) = std::sync::mpsc::channel::<()>();
    hub_access
        .call(false, move |owner| {
            owner.opening_pause = Some(Pause {
                ready: open_ready_tx,
                resume: open_resume_rx,
            });
            Ok(())
        })
        .await
        .unwrap();
    let act_to_task = tokio::spawn({
        let addr = server.addr;
        let path = format!("{base}/read");
        let tok = fix.token_secret.clone();
        let body = read_body.clone();
        async move { raw_http_post(addr, &path, &tok, &body, &[]).await }
    });
    timeout(Duration::from_secs(5), open_ready_rx)
        .await
        .unwrap()
        .unwrap();
    advance_virtual(Duration::from_secs(31)).await;
    let _ = open_resume_tx.send(());

    let r_act_to = timeout(Duration::from_secs(5), act_to_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(r_act_to.status, 504);
    assert_eq!(
        serde_json::from_slice::<Value>(&r_act_to.body).unwrap()["error"],
        "source_timeout"
    );
    let delta_step6 = wait_audit_closes(&inst, rows_before_step6, 1).await;
    assert_eq!(
        delta_step6
            .iter()
            .filter(|r| r.0 == "stop" && r.2 == "source_timeout")
            .count(),
        1,
        "activate open_deadline timeout must record stop(source_timeout), not cancelled"
    );
    assert_eq!(
        delta_step6
            .iter()
            .filter(|r| r.0 == "close" && r.2 == "source_timeout")
            .count(),
        1,
        "activate open_deadline timeout must record close(source_timeout), not cancelled"
    );
    assert_eq!(
        delta_step6.iter().filter(|r| r.0 == "open").count(),
        0,
        "open_deadline timeout inside activate_until must not emit open(allowed) or spurious open(denied, not_found)"
    );
    assert_eq!(
        delta_step6
            .iter()
            .filter(|r| r.0 == "read_file" && r.1 == "denied" && r.2 == "source_timeout")
            .count(),
        1
    );
    assert_eq!(delta_step6.iter().filter(|r| r.2 == "cancelled").count(), 0);

    server.shutdown().await.unwrap();
    assert_store_consistent(&inst);
}

#[tokio::test]
async fn sqlite_audit_write_failures_return_503_and_prevent_tail_release() {
    let inst = Installation::new();
    let hub = inst.start();
    let guest = MockSshGuest::start(1000).await;
    let big: Vec<u8> = (0..200_000).map(|i| (i & 0xFF) as u8).collect();
    guest.set_file("work", b"small.bin", b"tiny".to_vec());
    guest.set_file("work", b"big.bin", big.clone());
    guest.set_list("work", b"", br#"{"items":[]}"#.to_vec());

    let fix = setup_space_and_token(&hub, &inst).await;
    let env_id = rand_id();
    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        guest.running_input(1, "start-1", true),
    )
    .await
    .unwrap();

    let hub_targets = hub.targets();
    let server = LiveServer::start(hub).await;
    let base = format!("/api/spaces/{}/environments/{env_id}/files", fix.space_id);
    let binding = serde_json::from_slice::<Value>(
        &raw_http_post(
            server.addr,
            &format!("{base}/probe"),
            &fix.token_secret,
            "{}",
            &[],
        )
        .await
        .unwrap()
        .body,
    )
    .unwrap()["binding"]
        .clone();
    let db_path = inst.root.path().join("data/hub.sqlite3");
    let exec_sql = |sql: &str| {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(sql).unwrap();
    };

    // 1. SQLite failure during admit_file (`pending`) -> 503 unavailable on probe, list, read.
    exec_sql(
        "CREATE TRIGGER fail_admit BEFORE INSERT ON access_events
         WHEN NEW.action = 'pending'
         BEGIN SELECT RAISE(ABORT, 'admit failure'); END;",
    );
    for (op, body) in [
        ("probe", "{}".to_owned()),
        (
            "list",
            json!({"binding": binding, "rootId": "work", "pathB64": ""}).to_string(),
        ),
        (
            "read",
            json!({"binding": binding, "rootId": "work", "pathB64": b64(b"small.bin")}).to_string(),
        ),
    ] {
        let r = raw_http_post(
            server.addr,
            &format!("{base}/{op}"),
            &fix.token_secret,
            &body,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(r.status, 503, "admit_file SQLite failure on {op}");
        assert_eq!(
            serde_json::from_slice::<Value>(&r.body).unwrap()["error"],
            "unavailable"
        );
    }
    exec_sql("DROP TRIGGER fail_admit;");

    // 2. SQLite failure during finalize_before_commit (`read_file` denied on domain error) -> 503 unavailable (not 404).
    //    Narrowed to result='denied' so admit_file (`result='allowed'`) succeeds and SSH executes against the mock guest!
    let reqs_before_fin = guest.state.received_requests.load(Ordering::Acquire);
    exec_sql(
        "CREATE TRIGGER fail_finalize BEFORE INSERT ON access_events
         WHEN NEW.action = 'read_file' AND NEW.result = 'denied'
         BEGIN SELECT RAISE(ABORT, 'finalize failure'); END;",
    );
    let r_fin = raw_http_post(
        server.addr,
        &format!("{base}/read"),
        &fix.token_secret,
        &json!({"binding": binding, "rootId": "work", "pathB64": b64(b"missing.bin")}).to_string(),
        &[],
    )
    .await
    .unwrap();
    assert_eq!(r_fin.status, 503);
    assert_eq!(
        serde_json::from_slice::<Value>(&r_fin.body).unwrap()["error"],
        "unavailable"
    );
    assert_eq!(
        guest.state.received_requests.load(Ordering::Acquire),
        reqs_before_fin + 1,
        "fail_finalize must fire inside finalize_before_commit after SSH, not in admit_file"
    );
    exec_sql("DROP TRIGGER fail_finalize;");

    // 3. SQLite failure during finalize_before_commit(ProbeOk) and confirm_and_bind (`confirmed`)
    //    on probe, list, and small read -> 503 unavailable (never 200), and probe stop/close records
    //    `cancelled` (never `completed`).
    let rows_before_conf = wait_audit_settled(&inst).await;
    let confirmed_before = audit_rows(&inst)
        .iter()
        .filter(|r| r.0 == "confirmed")
        .count();
    exec_sql(
        "CREATE TRIGGER fail_confirmed BEFORE INSERT ON access_events
         WHEN NEW.action = 'confirmed'
         BEGIN SELECT RAISE(ABORT, 'confirmed failure'); END;",
    );
    for (op, body) in [
        ("probe", "{}".to_owned()),
        (
            "list",
            json!({"binding": binding, "rootId": "work", "pathB64": ""}).to_string(),
        ),
        (
            "read",
            json!({"binding": binding, "rootId": "work", "pathB64": b64(b"small.bin")}).to_string(),
        ),
    ] {
        let r = raw_http_post(
            server.addr,
            &format!("{base}/{op}"),
            &fix.token_secret,
            &body,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(r.status, 503, "confirmed SQLite failure on {op}");
        assert_eq!(
            serde_json::from_slice::<Value>(&r.body).unwrap()["error"],
            "unavailable"
        );
    }
    let delta_conf = wait_audit_closes(&inst, rows_before_conf, 3).await;
    assert_eq!(
        delta_conf.iter().filter(|r| r.2 == "completed").count(),
        0,
        "failed probe/list/read confirmation must never record completed"
    );
    assert_eq!(
        delta_conf
            .iter()
            .filter(|r| r.0 == "stop" && r.2 == "cancelled")
            .count(),
        3,
        "failed probe/list/read confirmation must record stop(cancelled)"
    );
    assert_eq!(
        delta_conf
            .iter()
            .filter(|r| r.0 == "close" && r.2 == "cancelled")
            .count(),
        3,
        "failed probe/list/read confirmation must record close(cancelled)"
    );

    // 4. SQLite failure during confirm_live (`confirmed`) right before releasing held 64 KiB tail ->
    //    MUST NOT release tail and MUST NOT emit confirmed!
    let r_big = raw_http_post(
        server.addr,
        &format!("{base}/read"),
        &fix.token_secret,
        &json!({"binding": binding, "rootId": "work", "pathB64": b64(b"big.bin")}).to_string(),
        &[],
    )
    .await
    .unwrap();
    assert_eq!(r_big.status, 200);
    assert!(
        r_big.body.len() <= big.len() - 65_536,
        "confirm_live SQLite failure MUST NOT release held 64 KiB tail (got {})",
        r_big.body.len()
    );
    exec_sql("DROP TRIGGER fail_confirmed;");

    let confirmed_after = audit_rows(&inst)
        .iter()
        .filter(|r| r.0 == "confirmed")
        .count();
    assert_eq!(confirmed_before, confirmed_after);

    // 5. SQLite failure during `open` (`PendingChannel::activate_until`) -> 503 unavailable on probe/list/read.
    let open_before = audit_rows(&inst)
        .iter()
        .filter(|r| r.0 == "open" && r.1 == "allowed")
        .count();
    exec_sql(
        "CREATE TRIGGER fail_open BEFORE INSERT ON access_events
         WHEN NEW.action = 'open' AND NEW.result = 'allowed'
         BEGIN SELECT RAISE(ABORT, 'open failure'); END;",
    );
    for (op, body) in [
        ("probe", "{}".to_owned()),
        (
            "list",
            json!({"binding": binding, "rootId": "work", "pathB64": ""}).to_string(),
        ),
        (
            "read",
            json!({"binding": binding, "rootId": "work", "pathB64": b64(b"small.bin")}).to_string(),
        ),
    ] {
        let r = raw_http_post(
            server.addr,
            &format!("{base}/{op}"),
            &fix.token_secret,
            &body,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(r.status, 503, "open SQLite failure on {op}");
        assert_eq!(
            serde_json::from_slice::<Value>(&r.body).unwrap()["error"],
            "unavailable"
        );
    }
    exec_sql("DROP TRIGGER fail_open;");
    assert_eq!(
        audit_rows(&inst)
            .iter()
            .filter(|r| r.0 == "open" && r.1 == "allowed")
            .count(),
        open_before
    );

    // 6. SQLite failure during admit_file target outcomes (stale_target, files_unavailable,
    //    and probe guest_not_running) must fail closed with 503 unavailable (never 409/200 without audit).
    exec_sql(
        "CREATE TRIGGER fail_admit_outcome BEFORE INSERT ON access_events
         WHEN NEW.reason IN ('stale_target', 'files_unavailable', 'guest_not_running')
         BEGIN SELECT RAISE(ABORT, 'admit outcome failure'); END;",
    );
    let mut stale = binding.clone();
    stale["generation"] = json!(99);
    let r_stale = raw_http_post(
        server.addr,
        &format!("{base}/read"),
        &fix.token_secret,
        &json!({"binding": stale, "rootId": "work", "pathB64": b64(b"small.bin")}).to_string(),
        &[],
    )
    .await
    .unwrap();
    assert_eq!(r_stale.status, 503);
    assert_eq!(
        serde_json::from_slice::<Value>(&r_stale.body).unwrap()["error"],
        "unavailable"
    );

    hub_targets
        .set(
            fix.space_id.clone(),
            env_id.clone(),
            TargetInput::Unverified,
        )
        .await
        .unwrap();
    let r_unv = raw_http_post(
        server.addr,
        &format!("{base}/list"),
        &fix.token_secret,
        &json!({"binding": binding, "rootId": "work", "pathB64": ""}).to_string(),
        &[],
    )
    .await
    .unwrap();
    assert_eq!(r_unv.status, 503);
    assert_eq!(
        serde_json::from_slice::<Value>(&r_unv.body).unwrap()["error"],
        "unavailable"
    );

    hub_targets
        .set(fix.space_id.clone(), env_id.clone(), TargetInput::Stopped)
        .await
        .unwrap();
    let r_stop = raw_http_post(
        server.addr,
        &format!("{base}/probe"),
        &fix.token_secret,
        "{}",
        &[],
    )
    .await
    .unwrap();
    assert_eq!(r_stop.status, 503);
    assert_eq!(
        serde_json::from_slice::<Value>(&r_stop.body).unwrap()["error"],
        "unavailable"
    );
    exec_sql("DROP TRIGGER fail_admit_outcome;");

    server.shutdown().await.unwrap();
    assert_store_consistent(&inst);
}

#[tokio::test]
async fn ssh_protocol_faults_stderr_burst_and_client_disconnect_free_slots() {
    let inst = Installation::new();
    let hub = inst.start();
    let guest = MockSshGuest::start(1000).await;
    let small: Vec<u8> = (0..65_536).map(|i| (i & 0xFF) as u8).collect();
    let big: Vec<u8> = (0..200_000).map(|i| ((i * 7) & 0xFF) as u8).collect();
    guest.set_file("work", b"small.bin", small);
    guest.set_file("work", b"big.bin", big.clone());

    let fix = setup_space_and_token(&hub, &inst).await;
    let env_id = rand_id();
    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        guest.running_input(1, "start-1", true),
    )
    .await
    .unwrap();

    let hub_tasks = hub.access.tasks.clone();
    let server = LiveServer::start(hub).await;
    let base = format!("/api/spaces/{}/environments/{env_id}/files", fix.space_id);
    let binding = serde_json::from_slice::<Value>(
        &raw_http_post(
            server.addr,
            &format!("{base}/probe"),
            &fix.token_secret,
            "{}",
            &[],
        )
        .await
        .unwrap()
        .body,
    )
    .unwrap()["binding"]
        .clone();
    let small_req =
        json!({"binding": binding, "rootId": "work", "pathB64": b64(b"small.bin")}).to_string();
    let big_req =
        json!({"binding": binding, "rootId": "work", "pathB64": b64(b"big.bin")}).to_string();

    let confirmed_before = audit_rows(&inst)
        .iter()
        .filter(|r| r.0 == "confirmed")
        .count();

    // 1. ExitSignal, duplicate EOF, duplicate ExitStatus, drop after greeting before length,
    //    drop after length before data, and stderr stretch burst -> all fail closed!
    let expected_big_prefix = big.len() - 65_536;
    let raw_big_req = format!(
        "POST {base}/read HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_req}",
        fix.token_secret,
        big_req.len()
    );
    for (small_fault, big_sync) in [
        (
            MockAction::ExitSignalAfterData { after_prefix: None },
            Some((
                expected_big_prefix,
                true,
                Box::new(|l: ReleaseLatch| MockAction::ExitSignalAfterData {
                    after_prefix: Some(l),
                }) as Box<dyn Fn(ReleaseLatch) -> MockAction>,
            )),
        ),
        (MockAction::DuplicateEof, None),
        (MockAction::DuplicateExitStatus, None),
        (MockAction::DropAfterGreetingBeforeLength, None),
        (MockAction::DropAfterLengthBeforeData, None),
        (
            MockAction::StderrStretchBurst {
                after_headers: None,
            },
            Some((
                0,
                false,
                Box::new(|l: ReleaseLatch| MockAction::StderrStretchBurst {
                    after_headers: Some(l),
                }) as Box<dyn Fn(ReleaseLatch) -> MockAction>,
            )),
        ),
    ] {
        let is_burst = matches!(small_fault, MockAction::StderrStretchBurst { .. });
        let is_pre_length = matches!(small_fault, MockAction::DropAfterGreetingBeforeLength);

        guest.set_action(small_fault.clone());
        let r_s = raw_http_post(
            server.addr,
            &format!("{base}/read"),
            &fix.token_secret,
            &small_req,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(r_s.status, 502, "small read fault must return 502");

        let r_b = if let Some((wait_bytes, exact_prefix, make_big)) = big_sync {
            let release = ReleaseLatch::new();
            guest.set_action(make_big(release.clone()));
            let (ready_tx, ready_rx) = oneshot::channel();
            let req_task = tokio::spawn({
                let addr = server.addr;
                let raw = raw_big_req.clone();
                async move { raw_http_post_wait_prefix(addr, raw, wait_bytes, ready_tx).await }
            });
            timeout(Duration::from_secs(5), ready_rx)
                .await
                .unwrap()
                .unwrap();
            release.release();
            let res = timeout(Duration::from_secs(5), req_task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if exact_prefix {
                assert_eq!(res.body.len(), expected_big_prefix);
            }
            res
        } else {
            guest.set_action(small_fault);
            raw_http_post(
                server.addr,
                &format!("{base}/read"),
                &fix.token_secret,
                &big_req,
                &[],
            )
            .await
            .unwrap()
        };
        if is_pre_length {
            assert_eq!(r_b.status, 502);
        } else {
            assert_eq!(r_b.status, 200);
            assert!(
                r_b.body.len() <= expected_big_prefix,
                "large read fault must hold and discard tail (got {})",
                r_b.body.len()
            );
        }
        if is_burst {
            let sent = guest.state.burst_sent.load(Ordering::Acquire);
            assert!(
                sent < 512,
                "StderrStretchBurst must disconnect early on stderr (sent {sent}/512)"
            );
        }
    }
    let _ = wait_audit_settled(&inst).await;
    assert_eq!(
        audit_rows(&inst)
            .iter()
            .filter(|r| r.0 == "confirmed")
            .count(),
        confirmed_before
    );

    // 2. Client TCP disconnect during SSH KEX (pre-commit) frees slot & SSH task immediately.
    guest.state.stall_before_kex.store(true, Ordering::Release);
    {
        let mut s = TcpStream::connect(server.addr).await.unwrap();
        let req = format!(
            "POST {base}/probe HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            fix.token_secret
        );
        s.write_all(req.as_bytes()).await.unwrap();
        timeout(Duration::from_secs(5), guest.state.kex_entered.notified())
            .await
            .unwrap();
        drop(s);
    }
    timeout(Duration::from_secs(5), hub_tasks.wait_drained())
        .await
        .unwrap();
    guest.state.stall_before_kex.store(false, Ordering::Release);
    guest.state.kex_release.notify_waiters();

    // 3. Client TCP disconnect post-N / pre-CLOSE while source holds stream open frees slot & task.
    let entered = Arc::new(Notify::new());
    let release = ReleaseLatch::new();
    guest.set_action(MockAction::PauseBeforeClose {
        entered: entered.clone(),
        release: release.clone(),
    });
    {
        let mut s = TcpStream::connect(server.addr).await.unwrap();
        let req = format!(
            "POST {base}/read HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_req}",
            fix.token_secret,
            big_req.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        // Read prefix chunk, then abruptly drop TCP socket BEFORE server sends CLOSE!
        let mut buf = [0u8; 4096];
        let _ = s.read(&mut buf).await;
        drop(s);
    }
    timeout(Duration::from_secs(5), hub_tasks.wait_drained())
        .await
        .unwrap();
    release.release();

    // Confirm all 8 file slots are completely free by issuing 8 parallel normal reads!
    guest.set_action(MockAction::Normal);
    let mut futs = Vec::new();
    for _ in 0..8 {
        let addr = server.addr;
        let path = format!("{base}/read");
        let tok = fix.token_secret.clone();
        let body = small_req.clone();
        futs.push(tokio::spawn(async move {
            raw_http_post(addr, &path, &tok, &body, &[]).await.unwrap()
        }));
    }
    for f in futs {
        let r = timeout(Duration::from_secs(5), f).await.unwrap().unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body.len(), 65_536);
    }

    server.shutdown().await.unwrap();
    assert_store_consistent(&inst);
}

#[tokio::test]
async fn owner_lag_delayed_body_m1_m2_targeted_revocations_and_stopped_slot_holders() {
    let inst = Installation::new();
    let hub = inst.start();
    let guest_a = MockSshGuest::start(1000).await;
    let payload: Vec<u8> = (0..180_000).map(|i| (i & 0xFF) as u8).collect();
    guest_a.set_file("work", b"big.bin", payload.clone());
    guest_a.set_list("work", b"", br#"{"items":[]}"#.to_vec());

    let fix = setup_space_and_token(&hub, &inst).await;
    let env_id = rand_id();
    let instance_id = guest_a.instance_id.clone();
    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        guest_a.running_input(1, "start-a", true),
    )
    .await
    .unwrap();

    // Add alice (session) and an automation token to the space.
    let inv = fix.admin.invite(&fix.space_id, "alice", 1).await;
    let alice_pass = secret();
    Client::new(&hub)
        .create(
            "/invitations/accept",
            json!({"token": invite_code(&inv), "password": alice_pass}),
        )
        .await;
    let alice = Client::new(&hub).login("alice", &alice_pass).await;
    let alice_m1 = field(
        &alice.get(&format!("/spaces/{}", fix.space_id)).await,
        "membershipId",
    )
    .to_owned();
    let acc_rev = fix.admin.access(&fix.space_id).await["revision"]
        .as_u64()
        .unwrap();
    let auto = fix
        .admin
        .create(
            &format!("/admin/spaces/{}/automations", fix.space_id),
            json!({"name": "bot", "revision": acc_rev}),
        )
        .await;
    let auto_id = field(&auto, "actorId").to_owned();
    let auto_secret = field(&auto, "token").to_owned();

    let hub_targets = hub.targets();
    let hub_access = hub.access.clone();
    let server = LiveServer::start(hub).await;
    let base = format!("/api/spaces/{}/environments/{env_id}/files", fix.space_id);

    let binding_a = serde_json::from_slice::<Value>(
        &raw_http_post(
            server.addr,
            &format!("{base}/probe"),
            &fix.token_secret,
            "{}",
            &[],
        )
        .await
        .unwrap()
        .body,
    )
    .unwrap()["binding"]
        .clone();

    // 1. Owner-lag: replace guest on same address? Use a second guest_b while Hub target points to
    //    guest_b's address with guest_a's expected host key -> 503 files_unavailable (0 auth attempts),
    //    then update Hub to guest_b's real host key -> old binding returns 409 stale_target (0 SSH)!
    let guest_b = MockSshGuest::start(1000).await;
    guest_b.set_file("work", b"big.bin", payload.clone());
    guest_b.set_list("work", b"", br#"{"items":[]}"#.to_vec());
    let mut roots = BTreeMap::new();
    roots.insert("work".to_owned(), "/home/dev".to_owned());
    hub_targets
        .set(
            fix.space_id.clone(),
            env_id.clone(),
            TargetInput::Running(Box::new(RunningGuest {
                generation: 1,
                instance_id: instance_id.clone(),
                start_marker: Some("start-a".to_owned()),
                address: guest_b.addr, // points to rotated guest B while Hub still expects key A!
                os_user: "dev".to_owned(),
                guest_host_key: guest_a.host_pub.clone(),
                service_key: guest_b.service_key.clone(),
                files: Some(FilePolicy { uid: 1000, roots }),
            })),
        )
        .await
        .unwrap();
    let lag_binding = serde_json::from_slice::<Value>(
        &raw_http_post(
            server.addr,
            &format!("{base}/probe"),
            &fix.token_secret,
            "{}",
            &[],
        )
        .await
        .unwrap()
        .body,
    )
    .unwrap();
    assert_eq!(lag_binding["state"], "unavailable");
    assert_eq!(lag_binding["reason"], "files_unavailable");
    // Use real binding_a (or fresh binding pointing at mismatched host) via direct read/list:
    // Re-publish guest_a's key first so we have a valid binding for the same target record, then test mismatch:
    let lag_read_binding = {
        let mut r = BTreeMap::new();
        r.insert("work".to_owned(), "/home/dev".to_owned());
        let bid = hub_targets
            .set(
                fix.space_id.clone(),
                env_id.clone(),
                TargetInput::Running(Box::new(RunningGuest {
                    generation: 2,
                    instance_id: instance_id.clone(),
                    start_marker: Some("start-a".to_owned()),
                    address: guest_b.addr,
                    os_user: "dev".to_owned(),
                    guest_host_key: guest_a.host_pub.clone(),
                    service_key: guest_b.service_key.clone(),
                    files: Some(FilePolicy {
                        uid: 1000,
                        roots: r,
                    }),
                })),
            )
            .await
            .unwrap()
            .unwrap();
        json!({
            "bindingId": bid,
            "generation": 2,
            "guestRunId": targets::guest_run_id_for(&guest_a.host_pub).unwrap()
        })
    };
    let b_auth_before = guest_b.state.auth_attempts.load(Ordering::Acquire);
    for (op, body) in [
        (
            "read",
            json!({"binding": lag_read_binding, "rootId": "work", "pathB64": b64(b"big.bin")})
                .to_string(),
        ),
        (
            "list",
            json!({"binding": lag_read_binding, "rootId": "work", "pathB64": ""}).to_string(),
        ),
    ] {
        let r = raw_http_post(
            server.addr,
            &format!("{base}/{op}"),
            &fix.token_secret,
            &body,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(r.status, 503, "Owner-lag mismatch on {op} must be 503");
        assert_eq!(
            serde_json::from_slice::<Value>(&r.body).unwrap()["error"],
            "files_unavailable"
        );
    }
    assert_eq!(
        guest_b.state.auth_attempts.load(Ordering::Acquire),
        b_auth_before,
        "0 auth attempts on host-key mismatch"
    );

    // Owner catches up to guest_b -> old binding_a / lag_read_binding returns 409 stale_target with 0 SSH!
    hub_targets
        .set(
            fix.space_id.clone(),
            env_id.clone(),
            guest_b.running_input_instance(&instance_id, 2, "start-b", true),
        )
        .await
        .unwrap();
    let b_reqs_before = guest_b.state.received_requests.load(Ordering::Acquire);
    for (op, body) in [
        (
            "read",
            json!({"binding": lag_read_binding, "rootId": "work", "pathB64": b64(b"big.bin")})
                .to_string(),
        ),
        (
            "list",
            json!({"binding": lag_read_binding, "rootId": "work", "pathB64": ""}).to_string(),
        ),
    ] {
        let r = raw_http_post(
            server.addr,
            &format!("{base}/{op}"),
            &fix.token_secret,
            &body,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(
            r.status, 409,
            "Post-catchup stale binding on {op} must be 409"
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&r.body).unwrap()["error"],
            "stale_target"
        );
    }
    assert_eq!(
        guest_b.state.received_requests.load(Ordering::Acquire),
        b_reqs_before
    );
    let _ = binding_a;
    let binding_b = serde_json::from_slice::<Value>(
        &raw_http_post(
            server.addr,
            &format!("{base}/probe"),
            &fix.token_secret,
            "{}",
            &[],
        )
        .await
        .unwrap()
        .body,
    )
    .unwrap()["binding"]
        .clone();

    // 2. Delayed last HTTP body byte across M1 -> M2 (for both `read` and `probe`) -> 404 with 0 SSH!
    let alice_cookie = alice.headers[header::COOKIE].to_str().unwrap().to_owned();
    let alice_csrf = alice.headers["x-csrf-token"].to_str().unwrap().to_owned();
    let ssh_before_m1m2 = guest_b.state.auth_attempts.load(Ordering::Acquire);
    let mut delayed_conns = Vec::new();
    for (op, body) in [
        (
            "probe",
            json!({"membershipId": alice_m1}).to_string(),
        ),
        (
            "read",
            json!({"membershipId": alice_m1, "binding": binding_b, "rootId": "work", "pathB64": b64(b"big.bin")}).to_string(),
        ),
    ] {
        let mut s = TcpStream::connect(server.addr).await.unwrap();
        let req_head = format!(
            "POST {base}/{op} HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nCookie: {alice_cookie}\r\nX-CSRF-Token: {alice_csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        s.write_all(req_head.as_bytes()).await.unwrap();
        s.write_all(&body.as_bytes()[..body.len() - 1]).await.unwrap();
        s.flush().await.unwrap();
        delayed_conns.push((s, body.as_bytes()[body.len() - 1]));
    }
    // Remove alice M1 and re-add alice -> M2 while final byte is still withheld.
    fix.admin
        .delete(&format!(
            "/admin/spaces/{}/members/{alice_m1}",
            fix.space_id
        ))
        .await;
    let rev = fix.admin.access(&fix.space_id).await["revision"]
        .as_u64()
        .unwrap();
    let alice_m2 = field(
        &fix.admin
            .create(
                &format!("/admin/spaces/{}/members", fix.space_id),
                json!({"login": "alice", "revision": rev}),
            )
            .await,
        "membershipId",
    )
    .to_owned();
    assert_ne!(alice_m1, alice_m2);

    for (mut s, last_byte) in delayed_conns {
        s.write_all(&[last_byte]).await.unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let resp = parse_raw_http(&raw).unwrap();
        assert_eq!(resp.status, 404, "delayed body across M1->M2 must be 404");
        assert_eq!(
            serde_json::from_slice::<Value>(&resp.body).unwrap()["error"],
            "not_found"
        );
    }
    assert_eq!(
        guest_b.state.auth_attempts.load(Ordering::Acquire),
        ssh_before_m1m2,
        "0 SSH attempts when M1 was revoked before final HTTP body byte"
    );

    // 3. Revocation before finalize_before_commit on protected error (`403 path_forbidden`) -> 404!
    let err_entered = Arc::new(Notify::new());
    let err_release = ReleaseLatch::new();
    guest_b.set_action(MockAction::PauseThenDomainError {
        entered: err_entered.clone(),
        release: err_release.clone(),
        code: "path_forbidden",
    });
    let alice_forb = tokio::spawn({
        let alice = alice.clone();
        let space_id = fix.space_id.clone();
        let env_id = env_id.clone();
        let binding_b = binding_b.clone();
        let alice_m2 = alice_m2.clone();
        async move {
            alice
                .call(
                    "POST",
                    &format!("/spaces/{space_id}/environments/{env_id}/files/read"),
                    json!({
                        "membershipId": alice_m2,
                        "binding": binding_b,
                        "rootId": "work",
                        "pathB64": b64(b"secret.bin")
                    }),
                    404,
                )
                .await
        }
    });
    timeout(Duration::from_secs(5), err_entered.notified())
        .await
        .unwrap();
    fix.admin
        .delete(&format!(
            "/admin/spaces/{}/members/{alice_m2}",
            fix.space_id
        ))
        .await;
    err_release.release();
    let e_forb = timeout(Duration::from_secs(5), alice_forb)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(field(&e_forb, "error"), "not_found");

    // Re-add alice as M3 for session sign-out revocation test below.
    let rev3 = fix.admin.access(&fix.space_id).await["revision"]
        .as_u64()
        .unwrap();
    let alice_m3 = field(
        &fix.admin
            .create(
                &format!("/admin/spaces/{}/members", fix.space_id),
                json!({"login": "alice", "revision": rev3}),
            )
            .await,
        "membershipId",
    )
    .to_owned();

    // 4. Targeted revocations during active streamed `read` (holding 64 KiB tail):
    //    (a) automation revocation, (b) session sign-out, (c) target binding update!
    // (a) Automation revocation (control token finishes unaffected).
    let tail_entered = Arc::new(Notify::new());
    let tail_release = ReleaseLatch::new();
    guest_b.set_action(MockAction::PauseBeforeClose {
        entered: tail_entered.clone(),
        release: tail_release.clone(),
    });
    let big_body =
        json!({"binding": binding_b, "rootId": "work", "pathB64": b64(b"big.bin")}).to_string();
    let expected_prefix = payload.len() - 65_536;
    let bearer_raw = |tok: &str| {
        format!(
            "POST {base}/read HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_body}",
            big_body.len()
        )
    };
    let (auto_tx, auto_rx) = oneshot::channel();
    let auto_read = tokio::spawn({
        let addr = server.addr;
        let req = bearer_raw(&auto_secret);
        async move {
            raw_http_post_wait_prefix(addr, req, expected_prefix, auto_tx)
                .await
                .unwrap()
        }
    });
    timeout(Duration::from_secs(5), tail_entered.notified())
        .await
        .unwrap();
    timeout(Duration::from_secs(5), auto_rx)
        .await
        .unwrap()
        .unwrap();
    let (ctrl_tx, ctrl_rx) = oneshot::channel();
    let ctrl_read = tokio::spawn({
        let addr = server.addr;
        let req = bearer_raw(&fix.token_secret);
        async move {
            raw_http_post_wait_prefix(addr, req, expected_prefix, ctrl_tx)
                .await
                .unwrap()
        }
    });
    timeout(Duration::from_secs(5), tail_entered.notified())
        .await
        .unwrap();
    timeout(Duration::from_secs(5), ctrl_rx)
        .await
        .unwrap()
        .unwrap();
    fix.admin
        .delete(&format!(
            "/admin/spaces/{}/automations/{auto_id}",
            fix.space_id
        ))
        .await;
    let r_auto = timeout(Duration::from_secs(5), auto_read)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_auto.status, 200);
    assert_eq!(
        r_auto.headers["content-length"],
        vec![payload.len().to_string()]
    );
    assert_eq!(r_auto.body.len(), expected_prefix);
    assert_eq!(r_auto.body.as_slice(), &payload[..expected_prefix]);
    tail_release.release();
    let r_ctrl = timeout(Duration::from_secs(5), ctrl_read)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_ctrl.status, 200);
    assert_eq!(r_ctrl.body, payload);

    // (b) Session sign-out during active streamed `read` stops transfer without delivering the tail.
    let sess_entered = Arc::new(Notify::new());
    let sess_release = ReleaseLatch::new();
    guest_b.set_action(MockAction::PauseBeforeClose {
        entered: sess_entered.clone(),
        release: sess_release.clone(),
    });
    let alice_body = json!({
        "membershipId": alice_m3,
        "binding": binding_b,
        "rootId": "work",
        "pathB64": b64(b"big.bin")
    })
    .to_string();
    let (sess_tx, sess_rx) = oneshot::channel();
    let sess_read = tokio::spawn({
        let addr = server.addr;
        let req = format!(
            "POST {base}/read HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nCookie: {alice_cookie}\r\nX-CSRF-Token: {alice_csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{alice_body}",
            alice_body.len()
        );
        async move {
            raw_http_post_wait_prefix(addr, req, expected_prefix, sess_tx)
                .await
                .unwrap()
        }
    });
    timeout(Duration::from_secs(5), sess_entered.notified())
        .await
        .unwrap();
    timeout(Duration::from_secs(5), sess_rx)
        .await
        .unwrap()
        .unwrap();
    alice.delete("/session").await;
    let r_sess = timeout(Duration::from_secs(5), sess_read)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_sess.status, 200);
    assert_eq!(
        r_sess.headers["content-length"],
        vec![payload.len().to_string()]
    );
    assert_eq!(r_sess.body.len(), expected_prefix);
    assert_eq!(r_sess.body.as_slice(), &payload[..expected_prefix]);
    sess_release.release();

    // (c) Target binding update during active streamed `read` stops transfer without tail!
    let tgt_entered = Arc::new(Notify::new());
    let tgt_release = ReleaseLatch::new();
    guest_b.set_action(MockAction::PauseBeforeClose {
        entered: tgt_entered.clone(),
        release: tgt_release.clone(),
    });
    let (tgt_tx, tgt_rx) = oneshot::channel();
    let tgt_read = tokio::spawn({
        let addr = server.addr;
        let req = bearer_raw(&fix.token_secret);
        async move {
            raw_http_post_wait_prefix(addr, req, expected_prefix, tgt_tx)
                .await
                .unwrap()
        }
    });
    timeout(Duration::from_secs(5), tgt_entered.notified())
        .await
        .unwrap();
    timeout(Duration::from_secs(5), tgt_rx)
        .await
        .unwrap()
        .unwrap();
    let guest_c = MockSshGuest::start(1000).await;
    guest_c.set_file("work", b"big.bin", payload.clone());
    guest_c.set_list("work", b"", br#"{"items":[]}"#.to_vec());
    hub_targets
        .set(
            fix.space_id.clone(),
            env_id.clone(),
            guest_c.running_input_instance(&instance_id, 3, "start-c", true),
        )
        .await
        .unwrap();
    let r_tgt = timeout(Duration::from_secs(5), tgt_read)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_tgt.status, 200);
    assert_eq!(
        r_tgt.headers["content-length"],
        vec![payload.len().to_string()]
    );
    assert_eq!(r_tgt.body.len(), expected_prefix);
    assert_eq!(r_tgt.body.as_slice(), &payload[..expected_prefix]);
    tgt_release.release();

    let binding_c = serde_json::from_slice::<Value>(
        &raw_http_post(
            server.addr,
            &format!("{base}/probe"),
            &fix.token_secret,
            "{}",
            &[],
        )
        .await
        .unwrap()
        .body,
    )
    .unwrap()["binding"]
        .clone();

    // 5. 8 stopped-but-held `SlotHolder`s STILL occupy file capacity -> 503 on probe, list, read
    //    until all holders drop, after which requests succeed!
    let mut held_holders = Vec::new();
    for _ in 0..8 {
        let p = hub_access
            .pending_by_binding(
                crate::access::channels::Evidence::Request {
                    credentials: fix.bearer.credentials(),
                    membership_id: None,
                },
                field(&binding_c, "bindingId").to_owned(),
                crate::access::channels::ChannelKind::File,
            )
            .await
            .unwrap();
        p.gate().stop("cancelled");
        held_holders.push(p.holder().clone());
        drop(p);
    }
    for (op, body) in [
        ("probe", "{}".to_owned()),
        (
            "list",
            json!({"binding": binding_c, "rootId": "work", "pathB64": ""}).to_string(),
        ),
        (
            "read",
            json!({"binding": binding_c, "rootId": "work", "pathB64": b64(b"big.bin")}).to_string(),
        ),
    ] {
        let r = raw_http_post(
            server.addr,
            &format!("{base}/{op}"),
            &fix.token_secret,
            &body,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(
            r.status, 503,
            "8 stopped-but-held SlotHolders must return 503 on {op}"
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&r.body).unwrap()["error"],
            "unavailable"
        );
    }
    drop(held_holders);
    let r_after = raw_http_post(
        server.addr,
        &format!("{base}/probe"),
        &fix.token_secret,
        "{}",
        &[],
    )
    .await
    .unwrap();
    assert_eq!(r_after.status, 200);

    server.shutdown().await.unwrap();
    assert_store_consistent(&inst);
}

#[tokio::test]
async fn file_channel_enforces_open_until_and_max_attempt_lifetime_via_monotonic_clock() {
    let inst = Installation::new();
    let (hub, time) = inst.timed();
    let guest = MockSshGuest::start(1000).await;
    let fix = setup_space_and_token(&hub, &inst).await;
    let env_id = rand_id();
    let bid = hub
        .set_target(
            fix.space_id.clone(),
            env_id.clone(),
            guest.running_input(1, "start-1", true),
        )
        .await
        .unwrap()
        .unwrap();

    let evidence = || crate::access::channels::Evidence::Request {
        credentials: fix.bearer.credentials(),
        membership_id: None,
    };

    // 1. Pending ChannelKind::File expires at 30s (`Gate.open_until`) with reason `expired`, not `cancelled`.
    let rows_before_open = wait_audit_settled(&inst).await;
    let p_open = hub
        .access
        .pending_by_binding(
            evidence(),
            bid.clone(),
            crate::access::channels::ChannelKind::File,
        )
        .await
        .unwrap();
    time.advance(29, 29);
    assert!(p_open.gate().is_alive());
    time.advance(1, 1);
    assert!(p_open.gate().is_stopped());
    assert_eq!(p_open.gate().stop_reason(), Some("expired"));
    drop(p_open);
    let delta_open = wait_audit_closes(&inst, rows_before_open, 1).await;
    assert_eq!(
        delta_open
            .iter()
            .filter(|r| r.0 == "stop" && r.2 == "expired")
            .count(),
        1
    );
    assert_eq!(
        delta_open
            .iter()
            .filter(|r| r.0 == "close" && r.2 == "expired")
            .count(),
        1
    );

    // 2. Active ChannelKind::File (bearer token with no session expiry) expires at 60 min (`MAX_ATTEMPT_LIFETIME`).
    let rows_before_max = wait_audit_settled(&inst).await;
    let p_active = hub
        .access
        .pending_by_binding(evidence(), bid, crate::access::channels::ChannelKind::File)
        .await
        .unwrap();
    let active = p_active
        .activate(&hub.access, guest.host_pub.clone())
        .await
        .unwrap();
    time.advance(3599, 3599);
    assert!(active.gate().is_alive());
    time.advance(1, 1);
    assert!(active.gate().is_stopped());
    assert_eq!(active.gate().stop_reason(), Some("expired"));
    drop(active);
    let delta_max = wait_audit_closes(&inst, rows_before_max, 1).await;
    assert_eq!(
        delta_max
            .iter()
            .filter(|r| r.0 == "stop" && r.2 == "expired")
            .count(),
        1
    );
    assert_eq!(
        delta_max
            .iter()
            .filter(|r| r.0 == "close" && r.2 == "expired")
            .count(),
        1
    );

    hub.shutdown().await.unwrap();
    assert_store_consistent(&inst);
}

#[tokio::test]
async fn live_server_enforces_30s_write_stall_and_75s_cumulative_timeout_end_to_end() {
    let inst = Installation::new();
    let hub = inst.start();
    let guest = MockSshGuest::start(1000).await;
    // 16 MiB exceeds Linux loopback socket buffers even under large autotuning,
    // and we additionally cap client SO_RCVBUF to 16 KiB before connect.
    let huge: Vec<u8> = vec![0x5Au8; 16 * 1024 * 1024];
    // 600 KiB exceeds mpsc::channel(4) + Hyper's first write buffer so pump blocks
    // in `reserve_stream_permit` on the 75s cumulative deadline (not 30s SSH progress).
    let medium: Vec<u8> = vec![0x3Cu8; 600 * 1024];
    guest.set_file("work", b"huge.bin", huge);
    guest.set_file("work", b"medium.bin", medium);

    let fix = setup_space_and_token(&hub, &inst).await;
    let env_id = rand_id();
    hub.set_target(
        fix.space_id.clone(),
        env_id.clone(),
        guest.running_input(1, "start-1", true),
    )
    .await
    .unwrap();

    let hub_tasks = hub.access.tasks.clone();
    let server = LiveServer::start(hub).await;
    let base = format!("/api/spaces/{}/environments/{env_id}/files", fix.space_id);
    let binding = serde_json::from_slice::<Value>(
        &raw_http_post(
            server.addr,
            &format!("{base}/probe"),
            &fix.token_secret,
            "{}",
            &[],
        )
        .await
        .unwrap()
        .body,
    )
    .unwrap()["binding"]
        .clone();

    // 1. End-to-end 30s write-stall watchdog: cap client SO_RCVBUF, read headers,
    //    and stop reading until loopback send/recv buffers saturate; verify pure-Tokio
    //    task drain fires at 30s (not 28s and not 75s) without racing Owner fsync.
    let rows_before_stall = wait_audit_settled(&inst).await;
    let written_before_stall = guest.state.total_tcp_written.load(Ordering::Acquire);
    let huge_body =
        json!({"binding": binding, "rootId": "work", "pathB64": b64(b"huge.bin")}).to_string();
    let sock = TcpSocket::new_v4().unwrap();
    rustix::net::sockopt::set_socket_recv_buffer_size(&sock, 16 * 1024).unwrap();
    let mut stalled_client = sock.connect(server.addr).await.unwrap();
    let req = format!(
        "POST {base}/read HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{huge_body}",
        fix.token_secret,
        huge_body.len()
    );
    stalled_client.write_all(req.as_bytes()).await.unwrap();
    let mut first_buf = [0u8; 64];
    let n = timeout(Duration::from_secs(5), stalled_client.read(&mut first_buf))
        .await
        .unwrap()
        .unwrap();
    assert!(n > 0);
    // Wait until server writes plateau (kernel loopback buffers + SSH window saturated)
    // so GatedTcpStream::poll_write has genuinely returned Poll::Pending and armed stall_timer.
    let sat_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut prev_written = written_before_stall;
    let mut stable_ticks = 0u8;
    while stable_ticks < 2 {
        assert!(
            tokio::time::Instant::now() < sat_deadline,
            "loopback socket buffers did not saturate in time"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
        let cur = guest.state.total_tcp_written.load(Ordering::Acquire);
        if cur > written_before_stall && cur == prev_written {
            stable_ticks += 1;
        } else {
            stable_ticks = 0;
            prev_written = cur;
        }
    }
    assert!(
        hub_tasks.active_count() > 0,
        "streamed read task must still be active once buffers saturate"
    );

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(28)).await;
    tokio::task::yield_now().await;
    assert!(
        hub_tasks.active_count() > 0,
        "30s write-stall watchdog must not fire early at 28s"
    );
    let mut stall_secs = 28u64;
    while hub_tasks.active_count() > 0 && stall_secs < 36 {
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        stall_secs += 1;
    }
    tokio::time::resume();
    drop(stalled_client);
    assert!(
        hub_tasks.active_count() == 0 && (29..=35).contains(&stall_secs),
        "expected ~30s write-stall abort (not 75s), active={}, stall_secs={stall_secs}",
        hub_tasks.active_count()
    );
    let delta_stall = wait_audit_closes(&inst, rows_before_stall, 1).await;
    assert_eq!(delta_stall.iter().filter(|r| r.0 == "confirmed").count(), 0);
    assert_eq!(
        delta_stall
            .iter()
            .filter(|r| r.0 == "stop" && r.2 == "source_timeout")
            .count(),
        1
    );
    assert_eq!(
        delta_stall
            .iter()
            .filter(|r| r.0 == "close" && r.2 == "source_timeout")
            .count(),
        1
    );

    // 2. End-to-end 75s cumulative timeout: use MockAction::Normal on a 600 KiB file
    //    with FirstWritePause so mpsc::channel(4) fills up and the pump genuinely waits
    //    in `reserve_stream_permit` on `bound.next_cumulative_deadline()` (75s), NOT
    //    the 30s SSH progress timeout. Verify still alive at 35s and 73s, aborts near 75s.
    guest.set_action(MockAction::Normal);
    let rows_before_cum = wait_audit_settled(&inst).await;
    let written_before_cum = guest.state.total_tcp_written.load(Ordering::Acquire);
    let (fw_entered_tx, fw_entered_rx) = oneshot::channel();
    let (fw_release_tx, fw_release_rx) = oneshot::channel();
    set_next_first_write_pause(
        server.addr,
        FirstWritePause {
            entered: fw_entered_tx,
            release: fw_release_rx,
        },
    );
    let med_body =
        json!({"binding": binding, "rootId": "work", "pathB64": b64(b"medium.bin")}).to_string();
    let cum_started = tokio::time::Instant::now();
    let cum_task = tokio::spawn({
        let addr = server.addr;
        let path = format!("{base}/read");
        let tok = fix.token_secret.clone();
        async move { raw_http_post(addr, &path, &tok, &med_body, &[]).await }
    });
    timeout(Duration::from_secs(5), fw_entered_rx)
        .await
        .unwrap()
        .unwrap();
    // Wait until the mock guest has pushed enough of the 600 KiB file to fill mpsc(4)
    // and park the pump in `reserve_stream_permit` (well past 160 KiB).
    let fill_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while guest.state.total_tcp_written.load(Ordering::Acquire) < written_before_cum + 160 * 1024 {
        assert!(
            tokio::time::Instant::now() < fill_deadline,
            "mock guest did not fill stream queue"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    tokio::time::pause();
    // Advance relative to `cum_started` (which precedes `request_received_at`) so setup
    // latency under parallel test load never eats into the 75s cumulative deadline headroom.
    tokio::time::advance(Duration::from_secs(35).saturating_sub(cum_started.elapsed())).await;
    tokio::task::yield_now().await;
    assert!(
        !cum_task.is_finished() && hub_tasks.active_count() > 0,
        "75s cumulative timeout test must NOT trigger 30s SSH/stall timeout at 35s"
    );
    // At 73s from `cum_started`: still alive right before the 75s cumulative deadline!
    tokio::time::advance(Duration::from_secs(73).saturating_sub(cum_started.elapsed())).await;
    tokio::task::yield_now().await;
    assert!(
        !cum_task.is_finished() && hub_tasks.active_count() > 0,
        "75s cumulative timeout must not fire early at 73s (elapsed={:?})",
        cum_started.elapsed()
    );
    // Step 1s at a time up to 78s until cumulative deadline fires and drains pump tasks.
    while cum_started.elapsed() < Duration::from_secs(78)
        && !(cum_task.is_finished() && hub_tasks.active_count() == 0)
    {
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }
    let cum_elapsed_secs = cum_started.elapsed().as_secs();
    assert!(
        cum_task.is_finished() && hub_tasks.active_count() == 0,
        "75s cumulative timeout did not abort and drain before resume (active={}, elapsed={}s)",
        hub_tasks.active_count(),
        cum_elapsed_secs
    );
    assert!(
        (74..=78).contains(&cum_elapsed_secs),
        "expected cumulative timeout near 75s, observed {cum_elapsed_secs}s"
    );
    tokio::time::resume();
    let _ = fw_release_tx.send(());
    let cum_res = timeout(Duration::from_secs(5), cum_task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        cum_res.is_err(),
        "75s cumulative timeout before first write must abort TCP socket with 0 bytes"
    );
    let delta_cum = wait_audit_closes(&inst, rows_before_cum, 1).await;
    assert_eq!(delta_cum.iter().filter(|r| r.0 == "confirmed").count(), 0);
    assert_eq!(
        delta_cum
            .iter()
            .filter(|r| r.0 == "stop" && r.2 == "source_timeout")
            .count(),
        1
    );
    assert_eq!(
        delta_cum
            .iter()
            .filter(|r| r.0 == "close" && r.2 == "source_timeout")
            .count(),
        1
    );

    server.shutdown().await.unwrap();
    assert_store_consistent(&inst);
}

#[tokio::test]
async fn serve_drains_active_streamed_read_on_owner_loss_and_http_task_panic() {
    // Part A: Unrelated HTTP connection task panic during an active streamed read aborts
    //         connections AND drains SSH tasks before returning, unlocking DirectoryLock immediately.
    {
        let inst = Installation::new();
        let hub = inst.start();
        let guest = MockSshGuest::start(1000).await;
        let payload: Vec<u8> = vec![0x77; 180_000];
        guest.set_file("work", b"big.bin", payload.clone());
        let fix = setup_space_and_token(&hub, &inst).await;
        let env_id = rand_id();
        hub.set_target(
            fix.space_id.clone(),
            env_id.clone(),
            guest.running_input(1, "start-1", true),
        )
        .await
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let routes = router(&hub).route(
            "/test-panic",
            get(|| async {
                panic!("injected http task panic");
                #[allow(unreachable_code)]
                ""
            }),
        );
        let (ready_tx, ready_rx) = oneshot::channel();
        let server_task = tokio::spawn(serve(
            listener,
            routes,
            hub,
            std::future::pending(),
            move || {
                let _ = ready_tx.send(());
                Ok(())
            },
        ));
        ready_rx.await.unwrap();

        let base = format!("/api/spaces/{}/environments/{env_id}/files", fix.space_id);
        let binding = serde_json::from_slice::<Value>(
            &raw_http_post(addr, &format!("{base}/probe"), &fix.token_secret, "{}", &[])
                .await
                .unwrap()
                .body,
        )
        .unwrap()["binding"]
            .clone();

        let entered = Arc::new(Notify::new());
        let release = ReleaseLatch::new();
        guest.set_action(MockAction::PauseBeforeClose {
            entered: entered.clone(),
            release: release.clone(),
        });
        let expected_prefix = payload.len() - 65_536;
        let big_body =
            json!({"binding": binding, "rootId": "work", "pathB64": b64(b"big.bin")}).to_string();
        let raw_req = format!(
            "POST {base}/read HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_body}",
            fix.token_secret,
            big_body.len()
        );
        let (prefix_tx, prefix_rx) = oneshot::channel();
        let read_task = tokio::spawn(async move {
            raw_http_post_wait_prefix(addr, raw_req, expected_prefix, prefix_tx).await
        });
        timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        timeout(Duration::from_secs(5), prefix_rx)
            .await
            .unwrap()
            .unwrap();

        // Trigger an unrelated HTTP connection task panic while the streamed read holds its tail.
        let mut panic_conn = TcpStream::connect(addr).await.unwrap();
        panic_conn
            .write_all(
                b"GET /test-panic HTTP/1.1\r\nHost: localhost:9000\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut discard = Vec::new();
        let _ = panic_conn.read_to_end(&mut discard).await;

        let serve_res = timeout(Duration::from_secs(10), server_task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            serve_res.is_err(),
            "serve() must return Err on HTTP task panic"
        );
        release.release();

        let r = timeout(Duration::from_secs(5), read_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body.len(), expected_prefix);

        let rows = audit_rows(&inst);
        assert_eq!(
            rows.iter()
                .filter(|r| r.0 == "stop" && r.2 == "shutdown")
                .count(),
            1
        );
        assert_eq!(
            rows.iter()
                .filter(|r| r.0 == "close" && r.2 == "shutdown")
                .count(),
            1
        );
        // DirectoryLock must ALREADY be unlocked immediately after serve() returns!
        assert_store_consistent(&inst);
    }

    // Part B: Owner loss during an active streamed read drains SSH tasks before serve() returns
    //         and releases DirectoryLock immediately.
    {
        let inst = Installation::new();
        let hub = inst.start();
        let guest = MockSshGuest::start(1000).await;
        let payload: Vec<u8> = vec![0x66; 180_000];
        guest.set_file("work", b"big.bin", payload.clone());
        let fix = setup_space_and_token(&hub, &inst).await;
        let env_id = rand_id();
        hub.set_target(
            fix.space_id.clone(),
            env_id.clone(),
            guest.running_input(1, "start-1", true),
        )
        .await
        .unwrap();

        let hub_access = hub.access.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let routes = router(&hub);
        let (ready_tx, ready_rx) = oneshot::channel();
        let server_task = tokio::spawn(serve(
            listener,
            routes,
            hub,
            std::future::pending(),
            move || {
                let _ = ready_tx.send(());
                Ok(())
            },
        ));
        ready_rx.await.unwrap();

        let base = format!("/api/spaces/{}/environments/{env_id}/files", fix.space_id);
        let binding = serde_json::from_slice::<Value>(
            &raw_http_post(addr, &format!("{base}/probe"), &fix.token_secret, "{}", &[])
                .await
                .unwrap()
                .body,
        )
        .unwrap()["binding"]
            .clone();

        let entered = Arc::new(Notify::new());
        let release = ReleaseLatch::new();
        guest.set_action(MockAction::PauseBeforeClose {
            entered: entered.clone(),
            release: release.clone(),
        });
        let expected_prefix = payload.len() - 65_536;
        let big_body =
            json!({"binding": binding, "rootId": "work", "pathB64": b64(b"big.bin")}).to_string();
        let raw_req = format!(
            "POST {base}/read HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_body}",
            fix.token_secret,
            big_body.len()
        );
        let (prefix_tx, prefix_rx) = oneshot::channel();
        let read_task = tokio::spawn(async move {
            raw_http_post_wait_prefix(addr, raw_req, expected_prefix, prefix_tx).await
        });
        timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        timeout(Duration::from_secs(5), prefix_rx)
            .await
            .unwrap()
            .unwrap();

        // Force Owner worker exit via uncertain commit on a durable write.
        hub_access
            .call(false, |owner| {
                owner.lose_commit_result = true;
                Ok(())
            })
            .await
            .unwrap();
        fix.admin
            .call("POST", "/admin/spaces", json!({"name": "TriggerLoss"}), 503)
            .await;

        let serve_res = timeout(Duration::from_secs(10), server_task)
            .await
            .unwrap()
            .unwrap();
        assert!(serve_res.is_err(), "serve() must return Err on owner loss");
        release.release();

        let r = timeout(Duration::from_secs(5), read_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body.len(), expected_prefix);

        // Background SSH task must have drained and dropped its SlotHolder so DirectoryLock is free!
        assert_store_consistent(&inst);
    }
}

#[tokio::test]
async fn target_control_queue_burst_does_not_starve_priority_revocations_and_supports_remove() {
    let inst = Installation::new();
    let hub = inst.start();
    let guest = MockSshGuest::start(1000).await;
    let fix = setup_space_and_token(&hub, &inst).await;
    let targets = hub.targets();

    // Pre-register an environment that will be removed directly inside the paused burst.
    let burst_removed_env = rand_id();
    targets
        .set(
            fix.space_id.clone(),
            burst_removed_env.clone(),
            guest.running_input_instance(&rand_id(), 1, "boot-0", true),
        )
        .await
        .unwrap();

    // Pause Owner, then enqueue 24 TargetControl::set calls + 1 TargetControl::remove
    // (> 16 priority slots) alongside a priority DELETE /me/tokens/{id} revocation:
    // none may fail with queue-full, and all must complete cleanly.
    let (paused_tx, paused_rx) = oneshot::channel::<()>();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel::<()>();
    let pause_job = tokio::spawn({
        let access = hub.access.clone();
        async move {
            access
                .call(false, move |_| {
                    let _ = paused_tx.send(());
                    let _ = resume_rx.recv();
                    Ok(())
                })
                .await
                .unwrap();
        }
    });
    timeout(Duration::from_secs(5), paused_rx)
        .await
        .unwrap()
        .unwrap();

    let mut env_ids = Vec::new();
    let mut set_tasks = Vec::new();
    for i in 0..24u64 {
        let env_id = rand_id();
        env_ids.push(env_id.clone());
        let tc = targets.clone();
        let space = fix.space_id.clone();
        let input = guest.running_input_instance(&rand_id(), i + 1, "boot-1", true);
        set_tasks.push(tokio::spawn(
            async move { tc.set(space, env_id, input).await },
        ));
    }
    let remove_in_burst = tokio::spawn({
        let tc = targets.clone();
        let env = burst_removed_env.clone();
        async move { tc.remove(env).await }
    });
    let revoke_task = tokio::spawn({
        let admin = fix.admin.clone();
        let tok_id = fix.token_id.clone();
        async move { admin.delete(&format!("/me/tokens/{tok_id}")).await }
    });
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let _ = resume_tx.send(());
    timeout(Duration::from_secs(5), pause_job)
        .await
        .unwrap()
        .unwrap();

    timeout(Duration::from_secs(5), revoke_task)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(5), remove_in_burst)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    for t in set_tasks {
        assert!(
            timeout(Duration::from_secs(5), t)
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .is_some()
        );
    }

    // Revoked token is rejected, burst-removed target returns 404, while admin can probe
    // one of the 24 new targets and remove it -> 404.
    fix.bearer.call("GET", "/me", Value::Null, 401).await;
    fix.admin
        .call(
            "POST",
            &format!(
                "/spaces/{}/environments/{burst_removed_env}/files/probe",
                fix.space_id
            ),
            json!({"membershipId": fix.membership_id}),
            404,
        )
        .await;
    let sample_env = env_ids[0].clone();
    let probe_path = format!(
        "/spaces/{}/environments/{sample_env}/files/probe",
        fix.space_id
    );
    let probed = fix
        .admin
        .call(
            "POST",
            &probe_path,
            json!({"membershipId": fix.membership_id}),
            200,
        )
        .await;
    assert_eq!(field(&probed, "state"), "prepared");

    targets.remove(sample_env).await.unwrap();
    fix.admin
        .call(
            "POST",
            &probe_path,
            json!({"membershipId": fix.membership_id}),
            404,
        )
        .await;

    hub.shutdown().await.unwrap();
    assert_store_consistent(&inst);
}
