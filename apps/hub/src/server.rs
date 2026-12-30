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

// Bound sockets and parser buffers separately from the decision queue.
const MAX_CONNECTIONS: usize = 256;
const TCP_USER_TIMEOUT_MS: u32 = 30_000;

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

async fn handle_connection(stream: TcpStream, routes: Router, mut closing: watch::Receiver<()>) {
    let service = TowerToHyperService::new(routes);
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .serve_connection(TokioIo::new(stream), service);
    tokio::pin!(connection);
    tokio::select! {
        _ = &mut connection => {}
        _ = closing.changed() => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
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
                    connections.spawn(handle_connection(stream, routes.clone(), closing.subscribe()));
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
    let mut result = result;
    if result.is_ok() {
        let drained = timeout(drain_timeout, async {
            while let Some(joined) = connections.join_next().await {
                if joined.is_err() {
                    result = Err(anyhow::anyhow!("HTTP connection task failed"));
                    break;
                }
            }
        })
        .await;
        if drained.is_err() || result.is_err() {
            let aborted = abort_connections(&mut connections).await;
            result = result.and(aborted);
        }
    } else {
        let _ = abort_connections(&mut connections).await;
    }
    #[cfg(test)]
    tests::check_network_wait(started.elapsed());
    hub.shutdown().await?;
    result
}

#[cfg(test)]
mod tests;
