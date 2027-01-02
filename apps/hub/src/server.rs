mod gate;

use std::{future::Future, io::ErrorKind, time::Duration};

use anyhow::Result;
use axum::Router;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rustix::io::Errno;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};

use crate::Hub;

#[cfg(test)]
pub(crate) use gate::FirstWritePause;
use gate::GatedTcpStream;
pub(crate) use gate::{BindError, BoundConn, CUMULATIVE_WRITE_TIMEOUT, ConnGate};
#[cfg(test)]
pub(crate) use tests::set_next_first_write_pause;

// Bound sockets and parser buffers separately from the decision queue.
const MAX_CONNECTIONS: usize = 256;
// Exceeds the 30s userspace write-stall watchdog on GatedTcpStream so Hub
// records a deterministic userspace timeout before the kernel aborts the socket.
const TCP_USER_TIMEOUT_MS: u32 = 45_000;
const HTTP_MAX_BUF_SIZE: usize = 64 * 1024;
const HTTP_MAX_HEADERS: usize = 64;

fn backoff_accept_error(error: &std::io::Error) -> bool {
    matches!(
        Errno::from_io_error(error),
        Some(
            Errno::MFILE
                | Errno::NFILE
                | Errno::NOBUFS
                | Errno::NOMEM
                | Errno::PROTO
                | Errno::HOSTUNREACH
                | Errno::NETDOWN
                | Errno::NOPROTOOPT
                | Errno::HOSTDOWN
                | Errno::NONET
                | Errno::OPNOTSUPP
                | Errno::NETUNREACH
        )
    )
}

async fn abort_connections(connections: &mut JoinSet<()>) -> Result<()> {
    connections.abort_all();
    let mut panicked = false;
    while let Some(joined) = connections.join_next().await {
        if joined.is_err_and(|error| error.is_panic()) {
            panicked = true;
        }
    }
    if panicked {
        Err(anyhow::anyhow!("HTTP connection task failed"))
    } else {
        Ok(())
    }
}

struct ConnGateService {
    inner: TowerToHyperService<Router>,
    conn_gate: ConnGate,
}

impl hyper::service::Service<axum::http::Request<hyper::body::Incoming>> for ConnGateService {
    type Response = <TowerToHyperService<Router> as hyper::service::Service<
        axum::http::Request<hyper::body::Incoming>,
    >>::Response;
    type Error = <TowerToHyperService<Router> as hyper::service::Service<
        axum::http::Request<hyper::body::Incoming>,
    >>::Error;
    type Future = <TowerToHyperService<Router> as hyper::service::Service<
        axum::http::Request<hyper::body::Incoming>,
    >>::Future;

    fn call(&self, mut req: axum::http::Request<hyper::body::Incoming>) -> Self::Future {
        req.extensions_mut().insert(self.conn_gate.clone());
        self.inner.call(req)
    }
}

async fn handle_connection(
    stream: TcpStream,
    routes: Router,
    mut closing: watch::Receiver<()>,
    conn_gate: ConnGate,
) {
    let gated = GatedTcpStream::new(stream, conn_gate.clone());
    let service = ConnGateService {
        inner: TowerToHyperService::new(routes),
        conn_gate: conn_gate.clone(),
    };
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .max_buf_size(HTTP_MAX_BUF_SIZE)
        .max_headers(HTTP_MAX_HEADERS)
        .half_close(false)
        .serve_connection(TokioIo::new(gated), service)
        .with_upgrades();
    tokio::pin!(connection);
    let mut aborted = conn_gate.subscribe_abort();
    tokio::select! {
        biased;
        _ = async { let _ = aborted.wait_for(|&v| v).await; } => {
            // Bound file connection aborted (revocation, target change, timeout):
            // drop immediately without graceful_shutdown().
        }
        res = &mut connection => {
            if res.is_ok() {
                conn_gate.mark_connection_complete();
            }
        }
        _ = closing.changed() => {
            if !conn_gate.is_bound() {
                connection.as_mut().graceful_shutdown();
                let _ = connection.await;
            }
        }
    }
}

// Retain the connection tasks themselves. Dropping an accept-loop future
// would leave stalled reads and blocked response writes alive.
pub async fn serve(
    listener: TcpListener,
    routes: Router,
    hub: Hub,
    stop: impl Future<Output = ()>,
    on_ready: impl FnOnce() -> Result<()>,
) -> Result<()> {
    serve_with_limit(
        listener,
        routes,
        hub,
        stop,
        on_ready,
        MAX_CONNECTIONS,
        Duration::from_secs(5),
        TCP_USER_TIMEOUT_MS,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_with_limit(
    listener: TcpListener,
    routes: Router,
    hub: Hub,
    stop: impl Future<Output = ()>,
    on_ready: impl FnOnce() -> Result<()>,
    limit: usize,
    drain_timeout: Duration,
    user_timeout_ms: u32,
) -> Result<()> {
    // Accepted sockets inherit the Linux limit on unacknowledged or
    // zero-window writes. An idle database decision has no such deadline.
    if let Err(error) = rustix::net::sockopt::set_tcp_user_timeout(&listener, user_timeout_ms)
        .map_err(anyhow::Error::from)
        .and_then(|()| on_ready())
    {
        let _ = hub.shutdown().await;
        return Err(error);
    }
    let (closing, _) = watch::channel(());
    let mut connections = JoinSet::new();
    let mut retry_at = None;
    tokio::pin!(stop);
    let result = loop {
        tokio::select! {
            biased;
            _ = hub.owner_lost() => break Err(anyhow::anyhow!("Access worker stopped")),
            _ = &mut stop => break Ok(()),
            Some(result) = connections.join_next() => {
                if result.is_err() {
                    break Err(anyhow::anyhow!("HTTP connection task failed"));
                }
            }
            accepted = async {
                if let Some(deadline) = retry_at {
                    sleep_until(deadline).await;
                }
                listener.accept().await
            }, if connections.len() < limit => match accepted {
                Ok((stream, _)) => {
                    retry_at = None;
                    if rustix::net::sockopt::set_tcp_user_timeout(&stream, user_timeout_ms).is_err()
                    {
                        continue;
                    }
                    let _ = stream.set_nodelay(true);
                    let conn_gate = ConnGate::new();
                    #[cfg(test)]
                    if let Ok(local_addr) = listener.local_addr() {
                        tests::attach_pause(local_addr, &conn_gate);
                    }
                    connections.spawn(handle_connection(
                        stream,
                        routes.clone(),
                        closing.subscribe(),
                        conn_gate,
                    ));
                }
                Err(error) if matches!(error.kind(),
                    ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset | ErrorKind::Interrupted
                ) => continue,
                Err(error) if backoff_accept_error(&error) => {
                    // Keep serving existing sessions and polling stop signals.
                    retry_at = Some(Instant::now() + Duration::from_millis(100));
                }
                Err(error) => break Err(error.into()),
            }
        }
    };
    drop(listener);
    hub.stop();
    #[cfg(test)]
    let started = Instant::now();
    drop(closing);
    let drain_deadline = Instant::now() + drain_timeout;
    let mut result = result;
    if result.is_ok() {
        let drained = timeout(drain_timeout, async {
            let http_drain = async {
                while let Some(joined) = connections.join_next().await {
                    if joined.is_err() {
                        return Err(anyhow::anyhow!("HTTP connection task failed"));
                    }
                }
                Ok(())
            };
            tokio::try_join!(http_drain, async {
                hub.wait_ssh_drained().await;
                Ok::<(), anyhow::Error>(())
            })
            .map(|((), ())| ())
        })
        .await;
        match drained {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                result = Err(err);
                let _ = abort_connections(&mut connections).await;
                let remaining = drain_deadline.saturating_duration_since(Instant::now());
                if !remaining.is_zero() {
                    let _ = timeout(remaining, hub.wait_ssh_drained()).await;
                }
            }
            Err(_) => {
                let aborted = abort_connections(&mut connections).await;
                result = result.and(aborted);
            }
        }
    } else {
        let _ = abort_connections(&mut connections).await;
        let _ = timeout(drain_timeout, hub.wait_ssh_drained()).await;
    }
    #[cfg(test)]
    tests::check_network_wait(started.elapsed());
    hub.shutdown().await?;
    result
}

#[cfg(test)]
mod tests;
