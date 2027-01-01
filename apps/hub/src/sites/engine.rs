//! A single HTTP/1 connection. A new connection always starts with identity.
use std::time::Duration;

use axum::body::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, StatusCode, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UnixStream,
    time::timeout,
};

use super::profile::{Endpoint, Profile, fingerprint};

const BUDGET: Duration = Duration::from_secs(5);
const BODY_LIMIT: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Failure {
    Offline,
    Unverified,
}

type Result<T> = std::result::Result<T, Failure>;
type Sender = http1::SendRequest<Empty<Bytes>>;

impl Profile {
    pub(crate) async fn verified(&self) -> bool {
        matches!(timeout(BUDGET, self.connect()).await, Ok(Ok(())))
    }

    async fn connect(&self) -> Result<()> {
        match &self.endpoint {
            Endpoint::Unix(path) => {
                let io = UnixStream::connect(path)
                    .await
                    .map_err(|_| Failure::Offline)?;
                self.exchange(io, "localhost").await
            }
            Endpoint::Https(endpoint) => {
                self.exchange(endpoint.connect().await?, &endpoint.authority)
                    .await
            }
        }
    }

    async fn exchange(&self, io: impl AsyncRead + AsyncWrite + Unpin, host: &str) -> Result<()> {
        let (mut client, connection) = http1::Builder::new()
            .max_buf_size(32 * 1024)
            .max_headers(64)
            .handshake(TokioIo::new(io))
            .await
            .map_err(|_| Failure::Offline)?;
        // Drive the socket inline. Cancellation drops it, including on
        // timeout. A completed driver can still have a buffered reply.
        let request = self.read(&mut client, host);
        tokio::pin!(request);
        tokio::select! {
            result = &mut request => result,
            _ = connection => request.await,
        }
    }

    async fn read(&self, client: &mut Sender, host: &str) -> Result<()> {
        #[derive(Deserialize)]
        struct Identity {
            #[serde(rename = "ID")]
            id: String,
        }

        let bytes = get(client, host, "/v1.53/info").await?;
        let info: Identity = serde_json::from_slice(&bytes).map_err(|_| Failure::Unverified)?;
        if fingerprint(&info.id) != Some(self.expected) {
            return Err(Failure::Unverified);
        }
        Ok(())
    }
}

async fn get(client: &mut Sender, host: &str, path: &str) -> Result<Bytes> {
    let request = Request::get(path)
        .header(header::HOST, host)
        .body(Empty::new())
        .map_err(|_| Failure::Unverified)?;
    client.ready().await.map_err(|_| Failure::Offline)?;
    let response = client.send_request(request).await.map_err(|error| {
        if error.is_parse() {
            Failure::Unverified
        } else {
            Failure::Offline
        }
    })?;
    if response.status() != StatusCode::OK
        || response.headers().contains_key(header::CONTENT_ENCODING)
    {
        return Err(Failure::Unverified);
    }
    let body = Limited::new(response.into_body(), BODY_LIMIT)
        .collect()
        .await
        .map_err(|error| {
            if error.is::<http_body_util::LengthLimitError>() {
                Failure::Unverified
            } else {
                Failure::Offline
            }
        })?
        .to_bytes();
    if body.trim_ascii_start().first() != Some(&b'{') {
        return Err(Failure::Unverified);
    }
    Ok(body)
}
