use std::{
    net::IpAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use hickory_resolver::TokioResolver;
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

// An omitted field is distinct from an explicit null.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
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
        if bytes.trim_ascii_start().first() != Some(&b'{') {
            return None;
        }
        let settings: Settings = serde_json::from_slice(&bytes).ok()?;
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

pub(super) struct Https {
    pub authority: String,
    name: ServerName<'static>,
    host: String,
    port: u16,
    resolver: Option<TokioResolver>,
    roots: Arc<RootCertStore>,
    key: Arc<CertifiedKey>,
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
        // Use cancellable DNS sockets instead of a blocking getaddrinfo
        // job that could outlive both the cycle and the directory lock.
        let resolver = if host.parse::<IpAddr>().is_ok() {
            None
        } else {
            Some(TokioResolver::builder_tokio().ok()?.build().ok()?)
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
            host,
            port,
            resolver,
            roots: Arc::new(roots),
            key: Arc::new(key),
        })
    }

    pub(super) async fn connect(&self) -> Result<TlsStream<TcpStream>, Failure> {
        let ip = match &self.resolver {
            Some(resolver) => resolver
                .lookup_ip(&self.host)
                .await
                .map_err(|_| Failure::Offline)?
                .iter()
                .next()
                .ok_or(Failure::Offline)?,
            None => self.host.parse().map_err(|_| Failure::Unverified)?,
        };
        let socket = TcpStream::connect((ip, self.port))
            .await
            .map_err(|_| Failure::Offline)?;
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
            .map_err(|_| Failure::Unverified)?;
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
