mod observations;
mod selection;

use std::{
    fs::{self, DirBuilder, Permissions},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{RootCertStore, ServerConfig, crypto::aws_lc_rs, server::WebPkiClientVerifier},
};

use super::{Profile, engine::Failure, profile::Dns};
use crate::{access::clock::Clock, store::Store};

fn private(path: &Path, data: impl AsRef<[u8]>) {
    fs::write(path, data).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

fn tls_server(dir: &Path, name: &str, request_client: bool) -> TlsAcceptor {
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().unwrap();
    let cert = ca.self_signed(&key).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    private(&dir.join("ca.pem"), cert.pem());
    let ca = Issuer::new(ca, key);
    let client = KeyPair::generate().unwrap();
    let certificate = CertificateParams::default()
        .signed_by(&client, &ca)
        .unwrap();
    private(&dir.join("cert.pem"), certificate.pem());
    private(&dir.join("key.pem"), client.serialize_pem());

    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![name.into()])
        .unwrap()
        .signed_by(&key, &ca)
        .unwrap();
    let provider = Arc::new(aws_lc_rs::default_provider());
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap();
    let server = if request_client {
        server.with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap(),
        )
    } else {
        server.with_no_client_auth()
    };
    TlsAcceptor::from(Arc::new(
        server
            .with_single_cert(
                vec![leaf.der().clone()],
                key.serialize_der().try_into().unwrap(),
            )
            .unwrap(),
    ))
}

async fn peer(listener: &TcpListener, acceptor: TlsAcceptor) -> bool {
    let (stream, _) = listener.accept().await.unwrap();
    let Ok(mut tls) = acceptor.accept(stream).await else {
        return false;
    };
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        if tls.read_exact(&mut b).await.is_err() {
            assert!(request.is_empty());
            return false;
        }
        request.push(b[0]);
    }
    assert!(request.starts_with(b"GET /v1.53/info HTTP/1.1\r\n"));
    assert!(tls.get_ref().1.peer_certificates().is_some());
    let body = r#"{"ID":"test-engine"}"#;
    tls.write_all(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    true
}

#[tokio::test]
async fn each_tls_connection_requires_both_certificates_before_http() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("store");
    Store::init(&dir, "admin", "Synthetic registration test").unwrap();
    let store = Store::open(&dir).unwrap();
    let files = dir.join("connections").join("alpha");
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&files)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let settings = |origin: &str| {
        private(
            &files.join("connection.json"),
            json!({
                "transport":"https", "origin":origin, "expectedEngineId":"test-engine",
                "guestRouteProvided":true,
            })
            .to_string(),
        )
    };
    let accept = tls_server(&files, "127.0.0.1", true);
    for invalid in [
        "http://localhost",
        "https://user@localhost",
        "https://host:0",
        "https://host/path/..",
        "https://host//",
        "https://host?key",
        "https://host#",
        "https://host\n",
        "https://host:",
        "https://host\\path",
    ] {
        settings(invalid);
        assert!(Profile::load(&store.owner, "alpha").is_none());
    }
    settings(&url);
    let profile = Profile::load(&store.owner, "alpha").unwrap();
    // Keep the same server chain while removing the request for a
    // client certificate. No previous handshake is sufficient.
    let no_request = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(accept.config().cert_resolver.clone());
    for (server, allowed) in [
        (accept.clone(), true),
        (TlsAcceptor::from(Arc::new(no_request)), false),
        (accept.clone(), true),
        (tls_server(&files, "127.0.0.1", true), false),
    ] {
        let (verified, saw_request) = timeout(Duration::from_secs(3), async {
            tokio::join!(profile.verified(), peer(&listener, server))
        })
        .await
        .unwrap();
        assert_eq!((verified, saw_request), (allowed, allowed));
    }
    check_tls_failures(&listener, &profile, &accept).await;
    tokio::time::pause();
    let stalled = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.read_u8().await.unwrap();
        tokio::time::advance(Duration::from_secs(5)).await;
        let mut bytes = [0; 512];
        while let Ok(n) = socket.read(&mut bytes).await {
            if n == 0 {
                break;
            }
        }
    };
    let (verified, ()) = tokio::join!(profile.verified(), stalled);
    assert!(!verified);
    tokio::time::resume();
    let wrong = tls_server(&files, "other.invalid", true);
    let profile = Profile::load(&store.owner, "alpha").unwrap();
    let result = tokio::join!(profile.verified(), peer(&listener, wrong));
    assert_eq!(result, (false, false));
    let no_auth = tls_server(&files, "127.0.0.1", false);
    let space: String = store
        .db
        .query_one("SELECT id FROM spaces", [], |row| row.get(0))
        .unwrap();
    drop(store);
    let request =
        json!({"spaceId":space,"profile":"alpha","name":"Builder","placement":"external"})
            .to_string();
    let (outcome, sent) = tokio::join!(
        Store::register_site(&dir, request.as_bytes()),
        peer(&listener, no_auth)
    );
    assert!(outcome.is_err() && !sent);
    let (ok, text) = Store::inspect(&dir).unwrap();
    assert!(ok && !text.contains("Site id=") && !text.contains("test-engine"));
}

async fn check_tls_failures(listener: &TcpListener, profile: &Profile, trusted: &TlsAcceptor) {
    // A TLS 1.3 server may reject the client after connect() has succeeded.
    let mut roots = RootCertStore::empty();
    let other = CertificateParams::default()
        .self_signed(&KeyPair::generate().unwrap())
        .unwrap();
    roots.add(other.der().clone()).unwrap();
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(trusted.config().cert_resolver.clone());
    let reject = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let server = TlsAcceptor::from(Arc::new(config));
        assert!(server.accept(&mut socket).await.is_err());
        socket.shutdown().await.unwrap();
        let _ = tokio::io::copy(&mut socket, &mut tokio::io::sink()).await;
    };
    let clock = Clock::default();
    let dns = Dns::default();
    let (observed, ()) = tokio::join!(profile.observe(&clock, &dns), reject);
    assert_eq!(observed.err(), Some(Failure::Unverified));

    // Drop the transport after the ClientHello without sending a TLS alert.
    let disconnect = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.read_u8().await.unwrap();
        socket.shutdown().await.unwrap();
    };
    let (observed, ()) = tokio::join!(profile.observe(&clock, &dns), disconnect);
    assert_eq!(observed.err(), Some(Failure::Offline));
}

#[tokio::test]
async fn early_tls13_alert_and_hostname_dns_recovery_and_fallback() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("store");
    Store::init(&dir, "admin", "Synthetic DNS test").unwrap();
    let store = Store::open(&dir).unwrap();
    let files = dir.join("connections").join("named");
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&files)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept = tls_server(&files, "engine.example.test", true);
    private(
        &files.join("connection.json"),
        json!({
            "transport":"https",
            "origin":format!("https://engine.example.test:{port}"),
            "expectedEngineId":"test-engine",
            "guestRouteProvided":true,
        })
        .to_string(),
    );
    let mut profile = Profile::load(&store.owner, "named").unwrap();
    let ready = Arc::new(AtomicBool::new(false));
    let flag = ready.clone();
    if let super::profile::Endpoint::Https(https) = &mut profile.endpoint {
        https.resolve_override = Some(Arc::new(move |host| {
            assert_eq!(host, "engine.example.test");
            if flag.load(Ordering::Relaxed) {
                // First IP is unlistening (ECONNREFUSED); connect must fall back to 127.0.0.1.
                Ok(vec![
                    "127.0.0.2".parse().unwrap(),
                    "127.0.0.1".parse().unwrap(),
                ])
            } else {
                Err(Failure::Offline)
            }
        }));
    } else {
        panic!("expected HTTPS profile");
    }
    let clock = Clock::default();
    let dns = Dns::default();
    assert_eq!(
        profile.observe(&clock, &dns).await.err(),
        Some(Failure::Offline)
    );
    ready.store(true, Ordering::Relaxed);
    let (observed, served) = tokio::join!(profile.observe(&clock, &dns), peer(&listener, accept));
    assert!(observed.is_ok() && served);

    // Exercise the real hickory-resolver path (no resolve_override) for localhost,
    // shared resolver caching (Arc::ptr_eq), and unresolvable .invalid -> Offline.
    let r1 = dns.resolver().unwrap();
    let r2 = dns.resolver().unwrap();
    assert!(Arc::ptr_eq(&r1, &r2));

    let local_files = dir.join("connections").join("local");
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&local_files)
        .unwrap();
    let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = local_listener.local_addr().unwrap().port();
    let local_accept = tls_server(&local_files, "localhost", true);
    private(
        &local_files.join("connection.json"),
        json!({
            "transport":"https",
            "origin":format!("https://localhost:{local_port}"),
            "expectedEngineId":"test-engine",
            "guestRouteProvided":true,
        })
        .to_string(),
    );
    let local_profile = Profile::load(&store.owner, "local").unwrap();
    let (observed, served) = tokio::join!(
        local_profile.observe(&clock, &dns),
        peer(&local_listener, local_accept.clone())
    );
    assert!(observed.is_ok() && served);

    // Early TLS 1.3 fatal alert sent from an independent OS thread before HTTP.
    let mut untrusted_roots = RootCertStore::empty();
    let other = CertificateParams::default()
        .self_signed(&KeyPair::generate().unwrap())
        .unwrap();
    untrusted_roots.add(other.der().clone()).unwrap();
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(untrusted_roots), provider.clone())
            .build()
            .unwrap();
    let reject_config = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(local_accept.config().cert_resolver.clone()),
    );
    let std_listener = local_listener.into_std().unwrap();
    let server_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            for _ in 0..4 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let acceptor = TlsAcceptor::from(reject_config.clone());
                assert!(acceptor.accept(&mut socket).await.is_err());
                let _ = socket.shutdown().await;
            }
        });
    });
    for _ in 0..4 {
        assert_eq!(
            local_profile.observe(&clock, &dns).await.err(),
            Some(Failure::Unverified)
        );
    }
    server_thread.join().unwrap();

    // Unresolvable hostname through real hickory-resolver maps to Offline.
    private(
        &local_files.join("connection.json"),
        json!({
            "transport":"https",
            "origin":"https://missing.invalid:2376",
            "expectedEngineId":"test-engine",
            "guestRouteProvided":true,
        })
        .to_string(),
    );
    let missing_profile = Profile::load(&store.owner, "local").unwrap();
    assert_eq!(
        missing_profile.observe(&clock, &dns).await.err(),
        Some(Failure::Offline)
    );

    // IPv6 literal origin when [::1] is available in the container.
    if let Ok(v6_listener) = TcpListener::bind("[::1]:0").await {
        let v6_port = v6_listener.local_addr().unwrap().port();
        let v6_accept = tls_server(&local_files, "::1", true);
        private(
            &local_files.join("connection.json"),
            json!({
                "transport":"https",
                "origin":format!("https://[::1]:{v6_port}"),
                "expectedEngineId":"test-engine",
                "guestRouteProvided":true,
            })
            .to_string(),
        );
        let v6_profile = Profile::load(&store.owner, "local").unwrap();
        let (observed, served) = tokio::join!(
            v6_profile.observe(&clock, &dns),
            peer(&v6_listener, v6_accept)
        );
        assert!(observed.is_ok() && served);
    }
}

#[tokio::test(start_paused = true)]
async fn staggered_multi_ip_connect_recovers_from_stalled_first_ip_and_interleaves_families() {
    use std::{
        io,
        net::IpAddr,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use super::profile::{dial_any, order_ips};

    let v4_1: IpAddr = "192.0.2.1".parse().unwrap();
    let v4_2: IpAddr = "192.0.2.2".parse().unwrap();
    let v6_1: IpAddr = "2001:db8::1".parse().unwrap();
    let v6_2: IpAddr = "2001:db8::2".parse().unwrap();
    assert_eq!(
        order_ips(vec![v4_1, v4_1, v4_2, v6_1]),
        vec![v4_1, v6_1, v4_2]
    );
    assert_eq!(order_ips(vec![v6_1, v6_2, v4_1]), vec![v6_1, v4_1, v6_2]);
    let many: Vec<IpAddr> = (1..=12)
        .map(|i| format!("192.0.2.{i}").parse().unwrap())
        .collect();
    assert_eq!(order_ips(many).len(), 8);

    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Stalled first IP (DROP) triggers staggered dial to second family at 250ms
    // and cancels the stalled dial on success.
    let dropped = Arc::new(AtomicUsize::new(0));
    let drop_flag = dropped.clone();
    let start = tokio::time::Instant::now();
    let winner = dial_any(vec![v4_1, v6_1], Duration::from_millis(250), move |ip| {
        let drop_flag = drop_flag.clone();
        async move {
            if ip == v4_1 {
                let _guard = DropCounter(drop_flag);
                std::future::pending::<io::Result<IpAddr>>().await
            } else {
                Ok(ip)
            }
        }
    })
    .await;
    assert_eq!(winner, Some(v6_1));
    assert_eq!(start.elapsed(), Duration::from_millis(250));
    tokio::task::yield_now().await;
    assert_eq!(dropped.load(Ordering::Relaxed), 1);

    // Immediate ECONNREFUSED on first IP dials second IP immediately without waiting 250ms.
    let start = tokio::time::Instant::now();
    let winner = dial_any(
        vec![v4_1, v4_2],
        Duration::from_millis(250),
        move |ip| async move {
            if ip == v4_1 {
                Err(io::Error::from(io::ErrorKind::ConnectionRefused))
            } else {
                Ok(ip)
            }
        },
    )
    .await;
    assert_eq!(winner, Some(v4_2));
    assert!(start.elapsed() < Duration::from_millis(50));

    // Stalled first IP -> staggered second IP gets ECONNREFUSED -> immediately dials third IP.
    let start = tokio::time::Instant::now();
    let winner = dial_any(
        vec![v4_1, v4_2, v6_1],
        Duration::from_millis(250),
        move |ip| async move {
            if ip == v4_1 {
                std::future::pending::<io::Result<IpAddr>>().await
            } else if ip == v6_1 {
                Err(io::Error::from(io::ErrorKind::ConnectionRefused))
            } else {
                Ok(ip)
            }
        },
    )
    .await;
    assert_eq!(winner, Some(v4_2));
    assert_eq!(start.elapsed(), Duration::from_millis(250));
}
