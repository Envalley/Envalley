use std::{
    fs,
    net::IpAddr,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use hickory_resolver::{TokioResolver, config::LookupIpStrategy};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        ClientConfig, HandshakeKind, RootCertStore, SignatureScheme,
        client::{ResolvesClientCert, Resumption},
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
        sign::CertifiedKey,
    },
};

use super::engine::Failure;
use crate::present;
use crate::{
    security::Hash,
    store::{DirectoryLock, ProfileDir},
};

pub(crate) fn valid_profile(name: &str) -> bool {
    name.len() <= 48
        && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

pub(super) fn fingerprint(id: &str) -> Option<Hash> {
    (!id.is_empty() && id.len() <= 1024 && id.trim() == id && !id.chars().any(char::is_control))
        .then(|| Sha256::digest(id.as_bytes()).into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Settings {
    transport: String,
    #[serde(default, deserialize_with = "present")]
    socket: Option<String>,
    #[serde(default, deserialize_with = "present")]
    origin: Option<String>,
    expected_engine_id: String,
    guest_route_provided: bool,
    #[serde(default, deserialize_with = "present")]
    stats_container_id: Option<String>,
}

pub(crate) struct Profile {
    pub(super) endpoint: Endpoint,
    pub(crate) expected: Hash,
    pub(super) guest_route: bool,
    pub(super) container: Option<String>,
}

pub(super) enum Endpoint {
    Unix(String),
    Https(Box<Https>),
}

impl Profile {
    pub(crate) fn load(owner: &DirectoryLock, name: &str) -> Option<Self> {
        let directory = owner.profile(name)?;
        let bytes = directory.read("connection.json", 16 * 1024)?;
        let settings: Settings = crate::json_object(&bytes)?;
        let expected = fingerprint(&settings.expected_engine_id)?;
        if let Some(id) = &settings.stats_container_id
            && (id.len() != 64 || !id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
        {
            return None;
        }
        let endpoint = match (
            settings.transport.as_str(),
            settings.socket,
            settings.origin,
        ) {
            ("unix", Some(path), None)
                if Path::new(&path).is_absolute() && !path.chars().any(char::is_control) =>
            {
                Endpoint::Unix(path)
            }
            ("https", None, Some(origin)) => {
                Endpoint::Https(Box::new(Https::load(&directory, &origin)?))
            }
            _ => return None,
        };
        Some(Self {
            endpoint,
            expected,
            guest_route: settings.guest_route_provided,
            container: settings.stats_container_id,
        })
    }
}

type FileStamp = Option<(Option<SystemTime>, u64, u64)>;

#[derive(PartialEq, Eq)]
struct ResolverStamp {
    resolv: FileStamp,
    hosts: FileStamp,
}

impl ResolverStamp {
    fn read() -> Self {
        let stat = |path: &str| {
            fs::metadata(path)
                .ok()
                .map(|m| (m.modified().ok(), m.len(), m.ino()))
        };
        Self {
            resolv: stat("/etc/resolv.conf"),
            hosts: stat("/etc/hosts"),
        }
    }
}

struct CachedResolver {
    resolver: Arc<TokioResolver>,
    stamp: ResolverStamp,
    checked: Instant,
}

// One shared lazy DNS resolver per collector runtime. Rebuilds only when
// uninitialized or after /etc/resolv.conf or /etc/hosts metadata changes,
// preserving TTL caching and avoiding per-poll synchronous config reads.
#[derive(Default)]
pub(super) struct Dns(Mutex<Option<CachedResolver>>);

impl Dns {
    pub(super) fn resolver(&self) -> Result<Arc<TokioResolver>, Failure> {
        let mut guard = self.0.lock().unwrap();
        let now = Instant::now();
        if let Some(cached) = guard.as_mut() {
            if now.saturating_duration_since(cached.checked) < Duration::from_secs(1) {
                return Ok(cached.resolver.clone());
            }
            let stamp = ResolverStamp::read();
            if stamp == cached.stamp {
                cached.checked = now;
                return Ok(cached.resolver.clone());
            }
        }
        let stamp = ResolverStamp::read();
        let mut builder = TokioResolver::builder_tokio().map_err(|_| Failure::Offline)?;
        builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        let resolver = Arc::new(builder.build().map_err(|_| Failure::Offline)?);
        *guard = Some(CachedResolver {
            resolver: resolver.clone(),
            stamp,
            checked: now,
        });
        Ok(resolver)
    }

    pub(super) async fn lookup(&self, host: &str) -> Result<Vec<IpAddr>, Failure> {
        let resolver = self.resolver()?;
        match resolver.lookup_ip(host).await {
            Ok(ips) => {
                let list: Vec<IpAddr> = ips.iter().collect();
                if list.is_empty() {
                    Err(Failure::Offline)
                } else {
                    Ok(list)
                }
            }
            Err(_) => {
                // Force a fresh metadata check on the next attempt in case
                // resolv.conf or hosts changed within the last second.
                if let Some(cached) = self.0.lock().unwrap().as_mut() {
                    cached.checked = Instant::now()
                        .checked_sub(Duration::from_secs(1))
                        .unwrap_or(cached.checked);
                }
                Err(Failure::Offline)
            }
        }
    }
}

enum Target {
    Ip(IpAddr),
    Name(String),
}

#[cfg(test)]
pub(super) type ResolverHook =
    Arc<dyn Fn(&str) -> std::result::Result<Vec<IpAddr>, Failure> + Send + Sync>;

pub(super) struct Https {
    pub authority: String,
    name: ServerName<'static>,
    target: Target,
    port: u16,
    roots: Arc<RootCertStore>,
    key: Arc<CertifiedKey>,
    #[cfg(test)]
    pub(super) resolve_override: Option<ResolverHook>,
}

// rustls may complete a handshake without ever being asked for a client
// certificate. Require a compatible signer on this particular connection.
#[derive(Debug)]
struct ClientIdentity {
    key: Arc<CertifiedKey>,
    selected: AtomicBool,
}

impl ResolvesClientCert for ClientIdentity {
    fn has_certs(&self) -> bool {
        true
    }

    fn resolve(&self, _: &[&[u8]], schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.key.key.choose_scheme(schemes)?;
        self.selected.store(true, Ordering::Relaxed);
        Some(self.key.clone())
    }
}

const CONNECT_STAGGER: Duration = Duration::from_millis(250);
const MAX_CONNECT_IPS: usize = 8;

pub(super) fn order_ips(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let first_v4 = ips.first().is_none_or(IpAddr::is_ipv4);
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for ip in ips {
        let bucket = if ip.is_ipv4() { &mut v4 } else { &mut v6 };
        if !bucket.contains(&ip) {
            bucket.push(ip);
        }
    }
    let (primary, secondary) = if first_v4 { (v4, v6) } else { (v6, v4) };
    let mut ordered = Vec::with_capacity((primary.len() + secondary.len()).min(MAX_CONNECT_IPS));
    let (mut p, mut s) = (primary.into_iter(), secondary.into_iter());
    while ordered.len() < MAX_CONNECT_IPS {
        match (p.next(), s.next()) {
            (Some(a), Some(b)) => {
                ordered.push(a);
                if ordered.len() < MAX_CONNECT_IPS {
                    ordered.push(b);
                }
            }
            (Some(a), None) => ordered.push(a),
            (None, Some(b)) => ordered.push(b),
            (None, None) => break,
        }
    }
    ordered
}

pub(super) async fn dial_any<T, F, Fut>(
    ips: Vec<IpAddr>,
    stagger: Duration,
    mut dial: F,
) -> Option<T>
where
    T: Send + 'static,
    F: FnMut(IpAddr) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<T>> + Send + 'static,
{
    let ips = order_ips(ips);
    if ips.len() <= 1 {
        let ip = ips.into_iter().next()?;
        return dial(ip).await.ok();
    }
    let mut pending = ips.into_iter();
    let mut attempts = tokio::task::JoinSet::new();
    if let Some(ip) = pending.next() {
        attempts.spawn(dial(ip));
    }
    loop {
        if pending.len() == 0 {
            while let Some(result) = attempts.join_next().await {
                if let Ok(Ok(stream)) = result {
                    return Some(stream);
                }
            }
            return None;
        }
        let delay = tokio::time::sleep(stagger);
        tokio::pin!(delay);
        tokio::select! {
            biased;
            result = attempts.join_next(), if !attempts.is_empty() => {
                match result {
                    Some(Ok(Ok(stream))) => return Some(stream),
                    Some(_) => {
                        if let Some(ip) = pending.next() {
                            attempts.spawn(dial(ip));
                        }
                    }
                    None => {}
                }
            }
            () = &mut delay => {
                if let Some(ip) = pending.next() {
                    attempts.spawn(dial(ip));
                }
            }
        }
    }
}

impl Https {
    fn load(dir: &ProfileDir, origin: &str) -> Option<Self> {
        let raw = origin.strip_prefix("https://")?;
        let authority = raw.strip_suffix('/').unwrap_or(raw);
        if authority.contains(['/', '@', '?', '#', '%', '\\'])
            || authority.ends_with(':')
            || authority
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return None;
        }
        let url = url::Url::parse(origin).ok()?;
        let host = url.host()?.to_string();
        let host = host.trim_matches(['[', ']']).to_owned();
        let name = ServerName::try_from(host.clone()).ok()?;
        let port = url.port_or_known_default().filter(|p| *p != 0)?;
        let target = match host.parse::<IpAddr>() {
            Ok(ip) => Target::Ip(ip),
            Err(_) => Target::Name(host),
        };
        const PEM_LIMIT: u64 = 1024 * 1024;
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&dir.read("ca.pem", PEM_LIMIT)?) {
            roots.add(cert.ok()?).ok()?;
        }
        if roots.is_empty() {
            return None;
        }
        let chain = CertificateDer::pem_slice_iter(&dir.read("cert.pem", PEM_LIMIT)?)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        let key = PrivateKeyDer::from_pem_slice(&dir.read("key.pem", PEM_LIMIT)?).ok()?;
        let key = CertifiedKey::from_der(chain, key, &aws_lc_rs::default_provider()).ok()?;
        key.keys_match().ok()?;
        let authority = url[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
        Some(Self {
            authority,
            name,
            target,
            port,
            roots: Arc::new(roots),
            key: Arc::new(key),
            #[cfg(test)]
            resolve_override: None,
        })
    }

    pub(super) async fn connect(&self, dns: &Dns) -> Result<TlsStream<TcpStream>, Failure> {
        let ips = match &self.target {
            Target::Ip(ip) => vec![*ip],
            Target::Name(host) => {
                #[cfg(test)]
                let resolved = if let Some(resolve) = &self.resolve_override {
                    resolve(host)?
                } else {
                    dns.lookup(host).await?
                };
                #[cfg(not(test))]
                let resolved = dns.lookup(host).await?;
                resolved
            }
        };
        let port = self.port;
        let socket = dial_any(ips, CONNECT_STAGGER, move |ip| {
            TcpStream::connect((ip, port))
        })
        .await
        .ok_or(Failure::Offline)?;
        let identity = Arc::new(ClientIdentity {
            key: self.key.clone(),
            selected: AtomicBool::new(false),
        });
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|_| Failure::Unverified)?
                .with_root_certificates(self.roots.clone())
                .with_client_cert_resolver(identity.clone());
        config.resumption = Resumption::disabled();
        let tls = TlsConnector::from(Arc::new(config))
            .connect(self.name.clone(), socket)
            .await
            .map_err(|error| Failure::transport(&error))?;
        if !identity.selected.load(Ordering::Relaxed)
            || !matches!(
                tls.get_ref().1.handshake_kind(),
                Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
            )
        {
            return Err(Failure::Unverified);
        }
        Ok(tls)
    }
}
