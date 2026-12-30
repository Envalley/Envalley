use std::{future::Future, io::ErrorKind, time::Duration};

use anyhow::Result;
use axum::Router;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::timeout,
};

use crate::Hub;

async fn handle_connection(stream: TcpStream, routes: Router, mut closing: watch::Receiver<()>) {
    let service = TowerToHyperService::new(routes);
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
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
    let (closing, _) = watch::channel(());
    let mut connections = JoinSet::new();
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
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    connections.spawn(handle_connection(stream, routes.clone(), closing.subscribe()));
                }
                Err(error) if matches!(error.kind(),
                    ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset | ErrorKind::Interrupted
                ) => continue,
                Err(error) => break Err(error.into()),
            }
        }
    };
    drop(listener);
    hub.stop();
    drop(closing);
    if result.is_err()
        || timeout(Duration::from_secs(5), async {
            while connections.join_next().await.is_some() {}
        })
        .await
        .is_err()
    {
        connections.shutdown().await;
    }
    hub.shutdown().await?;
    result
}

#[cfg(test)]
mod tests;
