//! A single HTTP/1 connection. A new connection always starts with identity.
use std::{error::Error, io, time::Duration};

use axum::body::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, StatusCode, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UnixStream,
    time::{Instant, timeout_at},
};

use super::{
    observation::{Info, Point, Sample},
    profile::{Endpoint, Profile, fingerprint},
};
use crate::access::clock::{Clock, Time};

const BUDGET: Duration = Duration::from_secs(5);
const BODY_LIMIT: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Failure {
    Offline,
    Unverified,
}

impl Failure {
    // TLS 1.3 alerts can arrive during an HTTP read, after the handshake
    // future has returned. Distinguish invalid data from a broken connection.
    pub(super) fn transport(mut error: &(dyn Error + 'static)) -> Self {
        loop {
            if error.downcast_ref::<io::Error>().is_some_and(|e| {
                matches!(
                    e.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput
                )
            }) || error
                .downcast_ref::<hyper::Error>()
                .is_some_and(hyper::Error::is_parse)
                || error.is::<http_body_util::LengthLimitError>()
            {
                return Self::Unverified;
            }
            let Some(source) = error.source() else {
                return Self::Offline;
            };
            error = source;
        }
    }
}

type Result<T> = std::result::Result<T, Failure>;
type Sender = http1::SendRequest<Empty<Bytes>>;

struct Cycle<'a> {
    clock: &'a Clock,
    started: Duration,
    deadline: Instant,
    stats: Option<&'a str>,
}

impl Cycle<'_> {
    fn expired(&self, now: Time) -> bool {
        now.boot.saturating_sub(self.started) >= BUDGET || Instant::now() >= self.deadline
    }
}

impl Profile {
    pub(crate) async fn verified(&self) -> bool {
        self.probe(&Clock::default(), None).await.is_ok()
    }

    pub(super) async fn observe(&self, clock: &Clock) -> Result<Sample> {
        self.probe(clock, self.container.as_deref()).await
    }

    async fn probe(&self, clock: &Clock, stats: Option<&str>) -> Result<Sample> {
        let start = Instant::now();
        let cycle = Cycle {
            clock,
            started: clock.read().boot,
            deadline: start + BUDGET,
            stats,
        };
        match &self.endpoint {
            Endpoint::Unix(path) => {
                let io = timeout_at(cycle.deadline, UnixStream::connect(path))
                    .await
                    .map_err(|_| Failure::Offline)?
                    .map_err(|_| Failure::Offline)?;
                self.exchange(io, "localhost", cycle).await
            }
            Endpoint::Https(endpoint) => {
                let connected = timeout_at(cycle.deadline, endpoint.connect())
                    .await
                    .map_err(|_| Failure::Offline)?;
                if cycle.expired(cycle.clock.read()) {
                    return Err(Failure::Offline);
                }
                self.exchange(connected?, &endpoint.authority, cycle).await
            }
        }
    }

    async fn exchange(
        &self,
        io: impl AsyncRead + AsyncWrite + Unpin,
        host: &str,
        cycle: Cycle<'_>,
    ) -> Result<Sample> {
        let (mut client, connection) = http1::Builder::new()
            .max_buf_size(32 * 1024)
            .max_headers(64)
            .handshake(TokioIo::new(io))
            .await
            .map_err(|_| Failure::Offline)?;
        // Drive the socket inline. Cancellation drops it, including on
        // timeout. A completed driver can still have a buffered reply.
        let request = self.read(&mut client, host, cycle);
        tokio::pin!(request);
        tokio::select! {
            result = &mut request => result,
            _ = connection => request.await,
        }
    }

    async fn read(&self, client: &mut Sender, host: &str, cycle: Cycle<'_>) -> Result<Sample> {
        #[derive(Deserialize)]
        struct Identity {
            #[serde(rename = "ID")]
            id: String,
        }

        if cycle.expired(cycle.clock.read()) {
            return Err(Failure::Offline);
        }
        let response = timeout_at(cycle.deadline, get(client, host, "/v1.53/info"))
            .await
            .map_err(|_| Failure::Offline)?;
        let received = cycle.clock.read();
        if cycle.expired(received) {
            return Err(Failure::Offline);
        }
        let bytes = response?;
        let text = std::str::from_utf8(&bytes).map_err(|_| Failure::Unverified)?;
        let identity: Identity = serde_json::from_str(text).map_err(|_| Failure::Unverified)?;
        if fingerprint(&identity.id) != Some(self.expected) {
            return Err(Failure::Unverified);
        }
        let info = Info::parse(&bytes, self.guest_route).ok_or(Failure::Unverified)?;
        if cycle.expired(cycle.clock.read()) {
            return Err(Failure::Offline);
        }
        let mut sample = Sample {
            info,
            received,
            point: None,
        };
        if let Some(id) = cycle
            .stats
            .filter(|_| info.capabilities.os == Some("linux"))
        {
            let path = format!("/v1.53/containers/{id}/stats?stream=false&one-shot=true");
            let stats_budget = Duration::from_secs(2);
            let deadline = cycle.deadline.min(Instant::now() + stats_budget);
            let stats = timeout_at(deadline, get(client, host, &path)).await;
            let end = cycle.clock.read();
            // The monotonic reads bracket both boot-time reads. An ordinary
            // stats timeout keeps verified info. A longer boot interval means
            // suspend also elapsed, even if both deadlines have now passed.
            let elapsed = end.boot.saturating_sub(cycle.started);
            if elapsed >= BUDGET && elapsed > (cycle.deadline - BUDGET).elapsed() {
                return Err(Failure::Offline);
            }
            if let Ok(Ok(bytes)) = stats
                && end.boot.saturating_sub(received.boot) < stats_budget
                && !cycle.expired(end)
                && Instant::now() < deadline
            {
                sample.point = Point::parse(&bytes, id, end);
            }
        }
        Ok(sample)
    }
}

async fn get(client: &mut Sender, host: &str, path: &str) -> Result<Bytes> {
    let request = Request::get(path)
        .header(header::HOST, host)
        .body(Empty::new())
        .map_err(|_| Failure::Unverified)?;
    client
        .ready()
        .await
        .map_err(|error| Failure::transport(&error))?;
    let response = client
        .send_request(request)
        .await
        .map_err(|error| Failure::transport(&error))?;
    if response.status() != StatusCode::OK
        || response.headers().contains_key(header::CONTENT_ENCODING)
    {
        return Err(Failure::Unverified);
    }
    let body = Limited::new(response.into_body(), BODY_LIMIT)
        .collect()
        .await
        .map_err(|error| Failure::transport(error.as_ref()))?
        .to_bytes();
    let text = std::str::from_utf8(&body).map_err(|_| Failure::Unverified)?;
    if text.trim_ascii_start().as_bytes().first() != Some(&b'{') {
        return Err(Failure::Unverified);
    }
    Ok(body)
}
