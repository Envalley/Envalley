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
) -> Result<()> {
    serve_with_limit(listener, routes, hub, stop, MAX_CONNECTIONS).await
}

async fn serve_with_limit(
    listener: TcpListener,
    routes: Router,
    hub: Hub,
    stop: impl Future<Output = ()>,
    limit: usize,
) -> Result<()> {
    // Accepted sockets inherit the Linux limit on unacknowledged or
    // zero-window writes. An idle database decision has no such deadline.
    rustix::net::sockopt::set_tcp_user_timeout(&listener, 30_000)?;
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
                    connections.spawn(handle_connection(stream, routes.clone(), closing.subscribe()));
                }
                Err(error) if matches!(error.kind(),
                    ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset | ErrorKind::Interrupted
                ) => continue,
                Err(error) if matches!(Errno::from_io_error(&error),
                    Some(Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM)
                ) => {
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
        let drained = timeout(Duration::from_secs(5), async {
            while let Some(joined) = connections.join_next().await {
                if joined.is_err() {
                    result = Err(anyhow::anyhow!("HTTP connection task failed"));
                    break;
                }
            }
        })
        .await;
        if drained.is_err() || result.is_err() {
            connections.shutdown().await;
        }
    } else {
        connections.shutdown().await;
    }
    #[cfg(test)]
    tests::check_network_wait(started.elapsed());
    hub.shutdown().await?;
    result
}

#[cfg(test)]
mod tests;
