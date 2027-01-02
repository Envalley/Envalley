//! Single-response HTTP file gate enforcing revocation, write-stall deadlines,
//! and slot lifetime directly at the Hub TCP socket boundary.
//!
//! `ConnGate` is strictly for single-response `Connection: close` file responses
//! (`list` and `read`). Unbound HTTP and upgraded WebSocket connections bypass
//! `ConnGate` via a lock-free `AtomicBool` fast path and MUST NOT bind `ConnGate`
//! (interactive bidirectional streams use `GatedIo::for_active` instead).
use std::{
    future::Future,
    io::{self, IoSlice},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::watch,
    time::{Instant, Sleep, sleep_until},
};

use crate::access::channels::{Gate, SlotHolder};

const WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const CUMULATIVE_WRITE_TIMEOUT: Duration = Duration::from_secs(75);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BindError {
    CumulativeTimeout,
    ConnectionUnavailable,
    GateStopped,
}

#[derive(Clone)]
pub(crate) struct ConnGate {
    inner: Arc<ConnGateInner>,
}

pub(crate) struct BoundConn {
    gate: Arc<Gate>,
    _holder: Arc<SlotHolder>,
    body_complete: AtomicBool,
    origin: Instant,
    /// Milliseconds elapsed since `origin` at the last byte accepted by the socket.
    last_write_ms: AtomicU64,
    #[cfg(test)]
    first_write_pause: Mutex<Option<FirstWritePause>>,
}

impl BoundConn {
    /// Returns the live deadline by which the next actual TCP write must occur
    /// under the 75-second cumulative inter-write limit (lock-free).
    pub(crate) fn next_cumulative_deadline(&self) -> Instant {
        let last_ms = self.last_write_ms.load(Ordering::Acquire);
        self.origin + Duration::from_millis(last_ms) + CUMULATIVE_WRITE_TIMEOUT
    }
}

#[cfg(test)]
pub(crate) struct FirstWritePause {
    pub entered: tokio::sync::oneshot::Sender<()>,
    pub release: tokio::sync::oneshot::Receiver<()>,
}

struct ConnGateInner {
    bound_flag: AtomicBool,
    bound: Mutex<Option<Arc<BoundConn>>>,
    /// Single source of truth for connection abort (updated both by `ConnGate::abort`
    /// and by `Gate::stop_locked` on revocation / target change / shutdown).
    aborted_tx: watch::Sender<bool>,
    #[cfg(test)]
    pending_pause: Mutex<Option<FirstWritePause>>,
}

impl ConnGate {
    pub(crate) fn new() -> Self {
        let (aborted_tx, _) = watch::channel(false);
        Self {
            inner: Arc::new(ConnGateInner {
                bound_flag: AtomicBool::new(false),
                bound: Mutex::new(None),
                aborted_tx,
                #[cfg(test)]
                pending_pause: Mutex::new(None),
            }),
        }
    }

    pub(crate) fn subscribe_abort(&self) -> watch::Receiver<bool> {
        self.inner.aborted_tx.subscribe()
    }

    fn is_aborted(&self) -> bool {
        *self.inner.aborted_tx.borrow()
    }

    pub(crate) fn is_bound(&self) -> bool {
        self.inner.bound_flag.load(Ordering::Acquire)
    }

    pub(crate) fn is_available(&self) -> bool {
        !self.is_bound() && !self.is_aborted()
    }

    pub(crate) fn abort(&self) {
        self.inner.aborted_tx.send_replace(true);
    }

    pub(crate) fn bind(
        &self,
        gate: Arc<Gate>,
        holder: Arc<SlotHolder>,
        request_received_at: Instant,
    ) -> Result<Arc<BoundConn>, BindError> {
        if Instant::now() >= request_received_at + CUMULATIVE_WRITE_TIMEOUT {
            return Err(BindError::CumulativeTimeout);
        }

        let mut slot = self.inner.bound.lock().unwrap();
        if slot.is_some() || self.is_aborted() {
            return Err(BindError::ConnectionUnavailable);
        }
        if !gate.attach_conn_abort(self.inner.aborted_tx.clone()) {
            return Err(BindError::GateStopped);
        }
        #[cfg(test)]
        let first_write_pause = self.inner.pending_pause.lock().unwrap().take();
        let bound = Arc::new(BoundConn {
            gate,
            _holder: holder,
            body_complete: AtomicBool::new(false),
            origin: request_received_at,
            last_write_ms: AtomicU64::new(0),
            #[cfg(test)]
            first_write_pause: Mutex::new(first_write_pause),
        });
        *slot = Some(bound.clone());
        self.inner.bound_flag.store(true, Ordering::Release);
        Ok(bound)
    }

    pub(crate) fn mark_body_complete(&self) {
        if !self.is_bound() {
            return;
        }
        if let Some(bound) = self.inner.bound.lock().unwrap().as_ref() {
            bound.body_complete.store(true, Ordering::Release);
        }
    }

    pub(crate) fn mark_connection_complete(&self) {
        if !self.is_bound() || self.is_aborted() {
            return;
        }
        if let Some(bound) = self.inner.bound.lock().unwrap().as_ref()
            && bound.body_complete.load(Ordering::Acquire)
        {
            bound.gate.stop("completed");
        }
    }

    fn abort_and_clear(&self) -> Option<Arc<BoundConn>> {
        let mut slot = self.inner.bound.lock().unwrap();
        self.inner.aborted_tx.send_replace(true);
        self.inner.bound_flag.store(false, Ordering::Release);
        slot.take()
    }

    #[cfg(test)]
    pub(crate) fn pause_first_write(&self, pause: FirstWritePause) {
        *self.inner.pending_pause.lock().unwrap() = Some(pause);
    }
}

pub(super) struct GatedTcpStream {
    inner: TcpStream,
    gate: ConnGate,
    /// Cached once the connection binds (a connection binds at most once),
    /// eliminating per-poll `Mutex` locks on both unbound and bound hot paths.
    cached_bound: Option<Arc<BoundConn>>,
    last_progress: Option<Instant>,
    stall_timer: Option<Pin<Box<Sleep>>>,
    stall_armed: bool,
    shutdown_clean: bool,
    #[cfg(test)]
    paused_release: Option<tokio::sync::oneshot::Receiver<()>>,
}

impl GatedTcpStream {
    pub(super) fn new(inner: TcpStream, gate: ConnGate) -> Self {
        Self {
            inner,
            gate,
            cached_bound: None,
            last_progress: None,
            stall_timer: None,
            stall_armed: false,
            shutdown_clean: false,
            #[cfg(test)]
            paused_release: None,
        }
    }

    fn bound(&mut self) -> Option<Arc<BoundConn>> {
        if let Some(bound) = &self.cached_bound {
            return Some(bound.clone());
        }
        if !self.gate.is_bound() {
            return None;
        }
        let bound = self.gate.inner.bound.lock().unwrap().clone();
        self.cached_bound = bound.clone();
        bound
    }

    fn record_progress(&mut self, bound: &BoundConn, now: Instant) {
        self.last_progress = Some(now);
        let ms = now.saturating_duration_since(bound.origin).as_millis() as u64;
        bound.last_write_ms.store(ms, Ordering::Release);
        self.stall_armed = false;
    }

    fn cumulative_deadline(&self, bound: &BoundConn) -> Instant {
        self.last_progress.unwrap_or(bound.origin) + CUMULATIVE_WRITE_TIMEOUT
    }

    fn check_cumulative(&self, bound: &BoundConn, now: Instant) -> Result<(), io::Error> {
        if now >= self.cumulative_deadline(bound) {
            bound.gate.stop("source_timeout");
            self.gate.abort();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP cumulative write timeout",
            ));
        }
        Ok(())
    }

    fn arm_and_poll_stall(
        &mut self,
        cx: &mut Context<'_>,
        bound: &BoundConn,
        now: Instant,
    ) -> Poll<io::Error> {
        let cumulative = self.cumulative_deadline(bound);
        let deadline = (now + WRITE_STALL_TIMEOUT).min(cumulative);
        if !self.stall_armed {
            match &mut self.stall_timer {
                Some(timer) => timer.as_mut().reset(deadline),
                None => self.stall_timer = Some(Box::pin(sleep_until(deadline))),
            }
            self.stall_armed = true;
        }
        if self
            .stall_timer
            .as_mut()
            .unwrap()
            .as_mut()
            .poll(cx)
            .is_ready()
        {
            self.stall_armed = false;
            bound.gate.stop("source_timeout");
            self.gate.abort();
            return Poll::Ready(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP write stalled",
            ));
        }
        Poll::Pending
    }

    #[cfg(test)]
    fn poll_test_pause(&mut self, cx: &mut Context<'_>, bound: &BoundConn) -> Poll<()> {
        if self.paused_release.is_none()
            && let Some(pause) = bound.first_write_pause.lock().unwrap().take()
        {
            let _ = pause.entered.send(());
            self.paused_release = Some(pause.release);
        }
        if let Some(release) = &mut self.paused_release {
            if Pin::new(release).poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.paused_release = None;
        }
        Poll::Ready(())
    }

    fn poll_write_with(
        &mut self,
        cx: &mut Context<'_>,
        write_op: impl FnOnce(Pin<&mut TcpStream>, &mut Context<'_>) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        let Some(bound) = self.bound() else {
            return write_op(Pin::new(&mut self.inner), cx);
        };
        if self.gate.is_aborted() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        #[cfg(test)]
        if self.poll_test_pause(cx, &bound).is_pending() {
            return Poll::Pending;
        }
        let now = Instant::now();
        if let Err(err) = self.check_cumulative(&bound, now) {
            return Poll::Ready(Err(err));
        }
        let inner = &mut self.inner;
        let result = bound
            .gate
            .poll_active_io(cx, |cx| write_op(Pin::new(&mut *inner), cx));
        match result {
            Poll::Ready(Ok(0)) => Poll::Ready(Ok(0)),
            Poll::Ready(Ok(n)) => {
                self.record_progress(&bound, now);
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => {
                bound.gate.stop("disconnected");
                self.gate.abort();
                Poll::Ready(Err(err))
            }
            Poll::Pending => match self.arm_and_poll_stall(cx, &bound, now) {
                Poll::Ready(err) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

impl Drop for GatedTcpStream {
    fn drop(&mut self) {
        let cached = self.cached_bound.take();
        let bound = self.gate.abort_and_clear().or(cached);
        if let Some(bound) = bound {
            let reason = if self.shutdown_clean && bound.body_complete.load(Ordering::Acquire) {
                "completed"
            } else {
                "disconnected"
            };
            bound.gate.stop(reason);
        }
    }
}

impl AsyncRead for GatedTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let had_capacity = buf.remaining() > 0;
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Some(bound) = self.bound() {
            let eof_or_err = match &poll {
                Poll::Ready(Ok(())) => had_capacity && buf.filled().len() == before,
                Poll::Ready(Err(_)) => true,
                Poll::Pending => false,
            };
            if eof_or_err && !bound.body_complete.load(Ordering::Acquire) {
                bound.gate.stop("disconnected");
                self.gate.abort();
            }
        }
        poll
    }
}

impl AsyncWrite for GatedTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_with(cx, |inner, cx| inner.poll_write(cx, buf))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_with(cx, |inner, cx| inner.poll_write_vectored(cx, bufs))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(bound) = self.bound() else {
            return Pin::new(&mut self.inner).poll_flush(cx);
        };
        if self.gate.is_aborted() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let now = Instant::now();
        if let Err(err) = self.check_cumulative(&bound, now) {
            return Poll::Ready(Err(err));
        }
        let inner = &mut self.inner;
        let result = bound
            .gate
            .poll_active_io(cx, |cx| Pin::new(&mut *inner).poll_flush(cx));
        match result {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => {
                bound.gate.stop("disconnected");
                self.gate.abort();
                Poll::Ready(Err(err))
            }
            Poll::Pending => match self.arm_and_poll_stall(cx, &bound, now) {
                Poll::Ready(err) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(bound) = self.bound() else {
            return Pin::new(&mut self.inner).poll_shutdown(cx);
        };
        if self.gate.is_aborted() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let inner = &mut self.inner;
        let result = bound
            .gate
            .poll_active_io(cx, |cx| Pin::new(&mut *inner).poll_shutdown(cx));
        if let Poll::Ready(Ok(())) = result {
            self.shutdown_clean = true;
            if bound.body_complete.load(Ordering::Acquire) {
                bound.gate.stop("completed");
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::{
        io::AsyncWriteExt,
        net::{TcpListener, TcpStream},
        time::{Duration, Instant, advance},
    };

    use super::{
        BindError, CUMULATIVE_WRITE_TIMEOUT, ConnGate, GatedTcpStream, WRITE_STALL_TIMEOUT,
    };
    use crate::access::channels::Gate;

    async fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (client.unwrap(), server.unwrap().0)
    }

    #[tokio::test]
    async fn write_stall_watchdog_fires_at_30s_and_stops_gate() {
        let (mut server_sock, _peer_unread) = loopback_pair().await;
        let chunk = vec![0x42u8; 64 * 1024];

        // Saturate loopback send/receive kernel buffers in real time until a write
        // genuinely blocks (no further draining by loopback softirq).
        loop {
            match tokio::time::timeout(Duration::from_millis(50), server_sock.write(&chunk)).await {
                Ok(Ok(n)) if n > 0 => continue,
                Ok(Ok(_)) => panic!("unexpected zero write while saturating loopback"),
                Ok(Err(err)) => panic!("unexpected write error while saturating loopback: {err}"),
                Err(_) => break,
            }
        }

        // Now pause virtual time so we can assert exact firing at 30s (not 29s and not 75s).
        tokio::time::pause();
        let conn_gate = ConnGate::new();
        let (gate, holder, _owner_tx) = Gate::test_active();
        let origin = Instant::now();
        conn_gate
            .bind(Arc::clone(&gate), Arc::clone(&holder), origin)
            .unwrap();

        let mut gated = GatedTcpStream::new(server_sock, conn_gate.clone());
        let write_task: tokio::task::JoinHandle<std::io::Result<()>> = tokio::spawn(async move {
            loop {
                match gated.write(&chunk).await {
                    Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                    Ok(_) => continue,
                    Err(err) => return Err(err),
                }
            }
        });

        tokio::task::yield_now().await;
        advance(WRITE_STALL_TIMEOUT - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(
            !write_task.is_finished(),
            "30s stall watchdog must not fire early at 29s"
        );
        assert!(gate.is_alive());

        advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(
            write_task.is_finished(),
            "30s stall watchdog must have fired by 31s (without auto-advancing to 75s)"
        );
        assert!(
            origin.elapsed() <= WRITE_STALL_TIMEOUT + Duration::from_secs(2),
            "stall watchdog elapsed {:?} exceeded 32s",
            origin.elapsed()
        );
        let err = write_task.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            err.to_string().contains("stalled"),
            "expected write-stall error, got: {err}"
        );
        assert_eq!(gate.stop_reason(), Some("source_timeout"));
        assert!(*conn_gate.subscribe_abort().borrow());
    }

    #[tokio::test(start_paused = true)]
    async fn cumulative_write_timeout_extends_on_progress_and_fires_after_75s_idle() {
        let (server_sock, _peer) = loopback_pair().await;
        let conn_gate = ConnGate::new();
        let (gate, holder, _owner_tx) = Gate::test_active();
        let origin = Instant::now();
        let bound = conn_gate
            .bind(Arc::clone(&gate), Arc::clone(&holder), origin)
            .unwrap();

        let mut gated = GatedTcpStream::new(server_sock, conn_gate.clone());
        assert_eq!(
            bound.next_cumulative_deadline(),
            origin + CUMULATIVE_WRITE_TIMEOUT
        );

        // Advance 70s (< 75s) and write 1 byte: must succeed and extend deadline to 70s + 75s = 145s.
        advance(Duration::from_secs(70)).await;
        gated.write_all(b"a").await.unwrap();
        assert_eq!(
            bound.next_cumulative_deadline(),
            origin + Duration::from_secs(70) + CUMULATIVE_WRITE_TIMEOUT
        );

        // Advance another 70s (total 140s > 75s, but only 70s since last write): still succeeds!
        advance(Duration::from_secs(70)).await;
        gated.write_all(b"b").await.unwrap();
        assert_eq!(
            bound.next_cumulative_deadline(),
            origin + Duration::from_secs(140) + CUMULATIVE_WRITE_TIMEOUT
        );
        assert!(gate.is_alive());

        // Advance full 75s without a write -> next write fails with TimedOut and stops gate.
        advance(CUMULATIVE_WRITE_TIMEOUT).await;
        let err = gated.write_all(b"c").await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(gate.stop_reason(), Some("source_timeout"));
        assert!(*conn_gate.subscribe_abort().borrow());
    }

    #[tokio::test(start_paused = true)]
    async fn bind_refuses_expired_cumulative_window_without_aborting_socket() {
        let conn_gate = ConnGate::new();
        let (gate, holder, _owner_tx) = Gate::test_active();
        let origin = Instant::now();
        advance(CUMULATIVE_WRITE_TIMEOUT).await;

        assert_eq!(
            conn_gate
                .bind(Arc::clone(&gate), Arc::clone(&holder), origin)
                .err(),
            Some(BindError::CumulativeTimeout)
        );
        assert!(
            gate.is_alive(),
            "bind refusal must be side-effect-free and leave stop reason to caller"
        );
        assert!(
            !*conn_gate.subscribe_abort().borrow(),
            "pre-commit bind refusal must leave socket un-aborted so JSON error can be sent"
        );
        drop(holder);
    }

    #[tokio::test]
    async fn poll_flush_does_not_reset_write_stall_watchdog() {
        let (mut server_sock, _peer_unread) = loopback_pair().await;
        let chunk = vec![0x55u8; 64 * 1024];

        loop {
            match tokio::time::timeout(Duration::from_millis(50), server_sock.write(&chunk)).await {
                Ok(Ok(n)) if n > 0 => continue,
                Ok(Ok(_)) => panic!("unexpected zero write while saturating loopback"),
                Ok(Err(err)) => panic!("unexpected write error while saturating loopback: {err}"),
                Err(_) => break,
            }
        }

        tokio::time::pause();
        let conn_gate = ConnGate::new();
        let (gate, holder, _owner_tx) = Gate::test_active();
        let origin = Instant::now();
        conn_gate
            .bind(Arc::clone(&gate), Arc::clone(&holder), origin)
            .unwrap();

        let gated = GatedTcpStream::new(server_sock, conn_gate.clone());
        // First write blocks and arms the 30s stall watchdog.
        let mut pinned = Box::pin(gated);
        let noop_waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(noop_waker);
        assert!(matches!(
            tokio::io::AsyncWrite::poll_write(pinned.as_mut(), &mut cx, &chunk),
            std::task::Poll::Pending
        ));

        // Interleave successful no-op poll_flush calls at t=10s and t=20s: must NOT reset watchdog!
        advance(Duration::from_secs(10)).await;
        assert!(matches!(
            tokio::io::AsyncWrite::poll_flush(pinned.as_mut(), &mut cx),
            std::task::Poll::Ready(Ok(()))
        ));
        advance(Duration::from_secs(10)).await;
        assert!(matches!(
            tokio::io::AsyncWrite::poll_flush(pinned.as_mut(), &mut cx),
            std::task::Poll::Ready(Ok(()))
        ));
        assert!(gate.is_alive());

        // At t=29s total (9s after second flush): still alive and write remains pending.
        advance(Duration::from_secs(9)).await;
        assert!(matches!(
            tokio::io::AsyncWrite::poll_write(pinned.as_mut(), &mut cx, &chunk),
            std::task::Poll::Pending
        ));
        assert!(gate.is_alive());

        // At t=31s total (only 11s after the second flush): synchronous poll_write must
        // fail immediately without virtual-time auto-advance!
        advance(Duration::from_secs(2)).await;
        let err = match tokio::io::AsyncWrite::poll_write(pinned.as_mut(), &mut cx, &chunk) {
            std::task::Poll::Ready(Err(err)) => err,
            other => panic!("expected immediate stall timeout at t=31s, got {other:?}"),
        };
        assert_eq!(origin.elapsed(), Duration::from_secs(31));
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("stalled"));
        assert_eq!(gate.stop_reason(), Some("source_timeout"));
        assert!(*conn_gate.subscribe_abort().borrow());
    }

    #[tokio::test]
    async fn bind_rejects_after_stream_drop_and_on_double_bind() {
        let (server_sock, _peer) = loopback_pair().await;
        let conn_gate = ConnGate::new();
        let gated = GatedTcpStream::new(server_sock, conn_gate.clone());
        drop(gated);

        let (gate, holder, _owner_tx) = Gate::test_active();
        assert_eq!(
            conn_gate
                .bind(Arc::clone(&gate), Arc::clone(&holder), Instant::now())
                .err(),
            Some(BindError::ConnectionUnavailable)
        );
        assert!(!conn_gate.is_available());

        // A live ConnGate also refuses a second bind on the same connection.
        let conn_gate2 = ConnGate::new();
        let _bound = conn_gate2
            .bind(Arc::clone(&gate), Arc::clone(&holder), Instant::now())
            .unwrap();
        assert_eq!(
            conn_gate2
                .bind(Arc::clone(&gate), Arc::clone(&holder), Instant::now())
                .err(),
            Some(BindError::ConnectionUnavailable)
        );
    }
}
