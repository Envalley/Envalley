use axum::{body::Body, extract::Request, routing::get};
use rustix::process::Signal;
use std::{
    env,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    sync::Notify,
};

use crate::{
    Hub, router,
    store::Store,
    support::{self, Process},
};

use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
};

static NEXT_PAUSE: LazyLock<Mutex<HashMap<SocketAddr, super::FirstWritePause>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(crate) fn set_next_first_write_pause(addr: SocketAddr, pause: super::FirstWritePause) {
    NEXT_PAUSE.lock().unwrap().insert(addr, pause);
}

pub(super) fn attach_pause(addr: SocketAddr, gate: &super::ConnGate) {
    if let Some(pause) = NEXT_PAUSE.lock().unwrap().remove(&addr) {
        gate.pause_first_write(pause);
    }
}

pub(super) fn check_network_wait(elapsed: Duration) {
    if matches!(env::var("HUB_DRAIN_TEST").as_deref(), Ok("read" | "write")) {
        println!("Network tasks stopped after {elapsed:?}");
        assert!((Duration::from_secs(5)..Duration::from_secs(6)).contains(&elapsed));
    }
}

async fn large_response() -> Body {
    Body::from(vec![0; 16 * 1024 * 1024])
}

#[tokio::test]
async fn stalled_response_releases_the_connection_while_serving() {
    use rustix::net::sockopt::tcp_user_timeout;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        time::timeout,
    };

    let root = tempfile::tempdir().unwrap();
    // 1. Default serve() configures the listener with TCP_USER_TIMEOUT = 45_000 ms BEFORE on_ready.
    let default_dir = root.path().join("default");
    Store::init(&default_dir, "admin", &crate::security::secret()).unwrap();
    let default_hub =
        Hub::start(Store::open(&default_dir).unwrap(), "http://localhost:9000").unwrap();
    let default_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let default_control = rustix::io::dup(&default_listener).unwrap();
    let (default_started, default_ready) = tokio::sync::oneshot::channel();
    let (default_stop, default_closed) = tokio::sync::oneshot::channel();
    let default_routes = router(&default_hub);
    let default_task = tokio::spawn(super::serve(
        default_listener,
        default_routes,
        default_hub,
        async move {
            default_closed.await.unwrap();
        },
        move || {
            let observed = tcp_user_timeout(&default_control).unwrap();
            drop(default_control);
            default_started.send(observed).unwrap();
            Ok(())
        },
    ));
    assert_eq!(default_ready.await.unwrap(), 45_000);
    default_stop.send(()).unwrap();
    timeout(Duration::from_secs(2), default_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // 1b. limit = 1 genuinely blocks a second request from entering until the first completes.
    let lim_dir = root.path().join("limit");
    Store::init(&lim_dir, "admin", &crate::security::secret()).unwrap();
    let lim_hub = Hub::start(Store::open(&lim_dir).unwrap(), "http://localhost:9000").unwrap();
    let lim_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lim_addr = lim_listener.local_addr().unwrap();
    let first_entered = Arc::new(Notify::new());
    let release_first = Arc::new(Notify::new());
    let second_entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (lim_started, lim_ready) = tokio::sync::oneshot::channel();
    let (lim_stop, lim_closed) = tokio::sync::oneshot::channel();
    let lim_routes = router(&lim_hub)
        .route(
            "/hold",
            get({
                let entered = first_entered.clone();
                let release = release_first.clone();
                move || async move {
                    entered.notify_one();
                    release.notified().await;
                    "first"
                }
            }),
        )
        .route(
            "/probe",
            get({
                let flag = second_entered.clone();
                move || async move {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    "second"
                }
            }),
        );
    let lim_task = tokio::spawn(super::serve_with_limit(
        lim_listener,
        lim_routes,
        lim_hub,
        async move {
            lim_closed.await.unwrap();
        },
        move || {
            lim_started.send(()).unwrap();
            Ok(())
        },
        1,
        Duration::from_secs(5),
        super::TCP_USER_TIMEOUT_MS,
    ));
    lim_ready.await.unwrap();
    let mut first_conn = TcpStream::connect(lim_addr).await.unwrap();
    first_conn
        .write_all(b"GET /hold HTTP/1.1\r\nHost: localhost:9000\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    timeout(Duration::from_secs(2), first_entered.notified())
        .await
        .unwrap();
    let mut second_conn = TcpStream::connect(lim_addr).await.unwrap();
    second_conn
        .write_all(b"GET /probe HTTP/1.1\r\nHost: localhost:9000\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!second_entered.load(std::sync::atomic::Ordering::SeqCst));
    release_first.notify_one();
    let mut first_reply = Vec::new();
    let mut second_reply = Vec::new();
    timeout(
        Duration::from_secs(2),
        first_conn.read_to_end(&mut first_reply),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(
        Duration::from_secs(2),
        second_conn.read_to_end(&mut second_reply),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(second_entered.load(std::sync::atomic::Ordering::SeqCst));
    assert!(first_reply.starts_with(b"HTTP/1.1 200") && second_reply.starts_with(b"HTTP/1.1 200"));
    lim_stop.send(()).unwrap();
    timeout(Duration::from_secs(2), lim_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // 2. Short timeout passed directly releases a stalled response slot even if listener option changes.
    let dir = root.path().join("store");
    Store::init(&dir, "admin", &crate::security::secret()).unwrap();
    let hub = Hub::start(Store::open(&dir).unwrap(), "http://localhost:9000").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control = rustix::io::dup(&listener).unwrap();
    let address = listener.local_addr().unwrap();
    let (started, ready) = tokio::sync::oneshot::channel();
    let (stop, closed) = tokio::sync::oneshot::channel();
    let routes = router(&hub).route("/large", get(large_response));
    let stopping = async move {
        closed.await.unwrap();
    };
    let task = tokio::spawn(super::serve_with_limit(
        listener,
        routes,
        hub,
        stopping,
        move || {
            started.send(()).unwrap();
            Ok(())
        },
        1,
        Duration::from_secs(5),
        400,
    ));
    ready.await.unwrap();
    rustix::net::sockopt::set_tcp_user_timeout(&control, 60_000).unwrap();
    drop(control);
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(b"GET /large HTTP/1.1\r\nHost: localhost:9000\r\n\r\n")
        .await
        .unwrap();
    client.read_exact(&mut [0; 16]).await.unwrap();
    // The stalled response occupies the only slot. A queued connection
    // can complete its handshake, but needs that slot to receive a reply.
    let mut health = TcpStream::connect(address).await.unwrap();
    health
        .write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost:9000\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(3), health.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200"));
    stop.send(()).unwrap();
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(client);
}

#[tokio::test]
async fn connection_task_panic_during_shutdown_drain_fails_serve() {
    use tokio::{io::AsyncWriteExt, net::TcpStream, time::timeout};

    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("store");
    Store::init(&dir, "admin", &crate::security::secret()).unwrap();
    let hub = Hub::start(Store::open(&dir).unwrap(), "http://localhost:9000").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let entered_route = entered.clone();
    let release_route = release.clone();
    let (stop, closed) = tokio::sync::oneshot::channel();
    async fn boom(entered: Arc<Notify>, release: Arc<Notify>) -> &'static str {
        entered.notify_one();
        release.notified().await;
        panic!("synthetic drain panic");
    }
    let routes = router(&hub).route("/boom", get(move || boom(entered_route, release_route)));
    let task = tokio::spawn(super::serve(
        listener,
        routes,
        hub,
        async move {
            let _ = closed.await;
        },
        || Ok(()),
    ));
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(b"GET /boom HTTP/1.1\r\nHost: localhost:9000\r\n\r\n")
        .await
        .unwrap();
    timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    stop.send(()).unwrap();
    tokio::task::yield_now().await;
    release.notify_one();
    let result = timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    assert!(result.is_err());
    assert!(Store::open(&dir).is_ok());

    // An HTTP connection panic must STILL fail `serve_with_limit` even when an SSH
    // task outlives `drain_timeout` (no swallowed panic on drain timeout).
    let dir2 = root.path().join("store-ssh-stuck");
    Store::init(&dir2, "admin", &crate::security::secret()).unwrap();
    let hub2 = Hub::start(Store::open(&dir2).unwrap(), "http://localhost:9000").unwrap();
    let stuck_ssh_guard = hub2.access.tasks.guard();
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address2 = listener2.local_addr().unwrap();
    let entered2 = Arc::new(Notify::new());
    let release2 = Arc::new(Notify::new());
    let e2 = entered2.clone();
    let r2 = release2.clone();
    let (stop2, closed2) = tokio::sync::oneshot::channel();
    let routes2 = router(&hub2).route("/boom", get(move || boom(e2, r2)));
    let task2 = tokio::spawn(super::serve_with_limit(
        listener2,
        routes2,
        hub2,
        async move {
            let _ = closed2.await;
        },
        || Ok(()),
        super::MAX_CONNECTIONS,
        Duration::from_millis(150),
        super::TCP_USER_TIMEOUT_MS,
    ));
    let mut client2 = TcpStream::connect(address2).await.unwrap();
    client2
        .write_all(b"GET /boom HTTP/1.1\r\nHost: localhost:9000\r\n\r\n")
        .await
        .unwrap();
    timeout(Duration::from_secs(2), entered2.notified())
        .await
        .unwrap();
    stop2.send(()).unwrap();
    tokio::task::yield_now().await;
    release2.notify_one();
    let result2 = timeout(Duration::from_secs(5), task2)
        .await
        .unwrap()
        .unwrap();
    assert!(
        result2.is_err(),
        "HTTP connection panic must not be swallowed when SSH drain times out"
    );
    drop(stuck_ssh_guard);
    assert!(Store::open(&dir2).is_ok());
}

#[tokio::test]
async fn http_upgrade_101_works_through_conn_gate_and_gated_tcp_stream() {
    use axum::http::{StatusCode, header};
    use hyper_util::rt::TokioIo;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        time::timeout,
    };

    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("store-upgrade");
    Store::init(&dir, "admin", &crate::security::secret()).unwrap();
    let hub = Hub::start(Store::open(&dir).unwrap(), "http://localhost:9000").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, closed) = tokio::sync::oneshot::channel();
    let (upgraded_tx, upgraded_rx) = tokio::sync::oneshot::channel();
    let upgraded_slot = Arc::new(Mutex::new(Some(upgraded_tx)));

    let routes = router(&hub).route(
        "/upgrade",
        get(move |req: Request| {
            let slot = upgraded_slot.clone();
            async move {
                let on_upgrade = hyper::upgrade::on(req);
                tokio::spawn(async move {
                    let upgraded = on_upgrade.await.unwrap();
                    let mut io = TokioIo::new(upgraded);
                    let mut buf = [0u8; 4];
                    io.read_exact(&mut buf).await.unwrap();
                    io.write_all(b"pong").await.unwrap();
                    io.flush().await.unwrap();
                    if let Some(tx) = slot.lock().unwrap().take() {
                        let _ = tx.send(buf);
                    }
                });
                axum::http::Response::builder()
                    .status(StatusCode::SWITCHING_PROTOCOLS)
                    .header(header::CONNECTION, "upgrade")
                    .header(header::UPGRADE, "envalley-test")
                    .body(Body::empty())
                    .unwrap()
            }
        }),
    );

    let task = tokio::spawn(super::serve(
        listener,
        routes,
        hub,
        async move {
            let _ = closed.await;
        },
        || Ok(()),
    ));

    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            b"GET /upgrade HTTP/1.1\r\nHost: localhost:9000\r\nConnection: Upgrade\r\nUpgrade: envalley-test\r\n\r\n",
        )
        .await
        .unwrap();

    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        timeout(Duration::from_secs(2), client.read_exact(&mut byte))
            .await
            .unwrap()
            .unwrap();
        head.push(byte[0]);
    }
    let head_str = String::from_utf8_lossy(&head);
    assert!(
        head_str.starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols, got {head_str:?}"
    );

    client.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    timeout(Duration::from_secs(2), client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"pong");
    assert_eq!(
        &timeout(Duration::from_secs(2), upgraded_rx)
            .await
            .unwrap()
            .unwrap(),
        b"ping"
    );
    drop(client);

    stop.send(()).unwrap();
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(Store::open(&dir).is_ok());
}

#[tokio::test]
async fn pre_accept_connection_inherits_tcp_user_timeout_and_abort_panic_fails_serve() {
    use rustix::{io::Errno, net::sockopt::tcp_user_timeout};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        time::timeout,
    };

    // 1. Transient Linux accept(2) errors are classified for backoff instead of stopping Hub.
    for code in [
        Errno::PROTO,
        Errno::HOSTUNREACH,
        Errno::NETDOWN,
        Errno::NOPROTOOPT,
        Errno::HOSTDOWN,
        Errno::NONET,
        Errno::OPNOTSUPP,
        Errno::NETUNREACH,
        Errno::MFILE,
        Errno::NFILE,
    ] {
        assert!(super::backoff_accept_error(
            &std::io::Error::from_raw_os_error(code.raw_os_error())
        ));
    }
    assert!(!super::backoff_accept_error(
        &std::io::Error::from_raw_os_error(Errno::INVAL.raw_os_error())
    ));

    // 2. A connection established before serve_with_limit starts still receives TCP_USER_TIMEOUT.
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("store");
    Store::init(&dir, "admin", &crate::security::secret()).unwrap();
    let hub = Hub::start(Store::open(&dir).unwrap(), "http://localhost:9000").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut preconnected = TcpStream::connect(address).await.unwrap();
    assert_eq!(tcp_user_timeout(&listener).unwrap(), 0);
    let (stop, closed) = tokio::sync::oneshot::channel();
    let routes = router(&hub).route("/large", get(large_response));
    let task = tokio::spawn(super::serve_with_limit(
        listener,
        routes,
        hub,
        async move {
            let _ = closed.await;
        },
        || Ok(()),
        1,
        Duration::from_secs(5),
        400,
    ));
    preconnected
        .write_all(b"GET /large HTTP/1.1\r\nHost: localhost:9000\r\n\r\n")
        .await
        .unwrap();
    preconnected.read_exact(&mut [0; 16]).await.unwrap();
    let mut health = TcpStream::connect(address).await.unwrap();
    health
        .write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost:9000\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(3), health.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200"));
    stop.send(()).unwrap();
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(preconnected);

    // 3. A panic triggered by forced abort after drain_timeout fails serve.
    let dir2 = root.path().join("store2");
    Store::init(&dir2, "admin", &crate::security::secret()).unwrap();
    let hub2 = Hub::start(Store::open(&dir2).unwrap(), "http://localhost:9000").unwrap();
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address2 = listener2.local_addr().unwrap();
    let entered = Arc::new(Notify::new());
    let entered_route = entered.clone();
    let (stop2, closed2) = tokio::sync::oneshot::channel();
    struct PanicOnDrop;
    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            panic!("synthetic abort drop panic");
        }
    }
    async fn hang(entered: Arc<Notify>) -> &'static str {
        let _guard = PanicOnDrop;
        entered.notify_one();
        std::future::pending::<()>().await;
        "never"
    }
    let routes2 = router(&hub2).route("/hang", get(move || hang(entered_route)));
    let task2 = tokio::spawn(super::serve_with_limit(
        listener2,
        routes2,
        hub2,
        async move {
            let _ = closed2.await;
        },
        || Ok(()),
        4,
        Duration::from_millis(50),
        super::TCP_USER_TIMEOUT_MS,
    ));
    let mut client2 = TcpStream::connect(address2).await.unwrap();
    client2
        .write_all(b"GET /hang HTTP/1.1\r\nHost: localhost:9000\r\n\r\n")
        .await
        .unwrap();
    timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    stop2.send(()).unwrap();
    let result = timeout(Duration::from_secs(2), task2)
        .await
        .unwrap()
        .unwrap();
    assert!(result.is_err());
    assert!(Store::open(&dir2).is_ok());
}

async fn server() {
    let mut term = signal(SignalKind::terminate()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let store = Store::open(Path::new("store")).unwrap();
    let hub = Hub::start(store, "http://localhost:9000").unwrap();
    let finish = Arc::new(Notify::new());
    let release = finish.clone();
    let routes = router(&hub)
        .route(
            "/slow",
            get(move || async move {
                println!("Handling request");
                finish.notified().await;
                "finished"
            }),
        )
        .route("/large", get(large_response))
        .layer(axum::middleware::from_fn(
            |req: Request, next: axum::middleware::Next| async move {
                if req.uri().path() == "/api/session" {
                    println!("Reading request");
                }
                next.run(req).await
            },
        ));
    super::serve(
        listener,
        routes,
        hub,
        async move {
            term.recv().await;
            println!("Stopping");
            if env::var("HUB_DRAIN_TEST").as_deref() == Ok("slow") {
                std::thread::spawn(move || {
                    if std::io::stdin().read_exact(&mut [0]).is_ok() {
                        release.notify_one();
                    }
                });
            }
        },
        move || {
            println!("Listening on http://{address}");
            Ok(())
        },
    )
    .await
    .unwrap();
}

// Submit a change on another socket and leave the owner at its commit barrier.
fn create_team(address: SocketAddr, store_id: &str, password: &str) -> TcpStream {
    let post = |path: &str, headers: &str, data: &str| {
        let mut socket = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write!(
            socket,
            "POST /api/{path} HTTP/1.1\r\n\
            Host: localhost:9000\r\nOrigin: http://localhost:9000\r\n\
            X-Envalley-Request: 1\r\nConnection: close\r\n\
            Content-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{data}",
            data.len()
        )
        .unwrap();
        socket
    };
    let body = serde_json::json!({"login":"admin","password":password});
    let mut reply = String::new();
    post(
        "session",
        &format!("X-Envalley-Store: {store_id}\r\n"),
        &body.to_string(),
    )
    .read_to_string(&mut reply)
    .unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"));
    let (headers, body) = reply.split_once("\r\n\r\n").unwrap();
    let cookie = headers
        .lines()
        .find_map(|line| {
            line.strip_prefix("set-cookie: ")?
                .split_once(';')
                .map(|(value, _)| value)
        })
        .unwrap();
    let session: serde_json::Value = serde_json::from_str(body).unwrap();
    let csrf = session["csrfToken"].as_str().unwrap();
    post(
        "admin/spaces",
        &format!("Cookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\n"),
        r#"{"name":"Drain"}"#,
    )
}

#[tokio::test]
async fn termination_drains_ready_responses_and_cuts_off_stalled_connections() {
    if env::var_os("HUB_DRAIN_TEST").is_some() {
        server().await;
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut children = Vec::new();
    for mode in ["slow", "read", "write"] {
        let dir_path = root.path().join(mode);
        std::fs::create_dir(&dir_path).unwrap();
        let data = dir_path.join("store");
        let password = crate::security::secret();
        Store::init(&data, "admin", &password).unwrap();
        let mut command = Command::new(env::current_exe().unwrap());
        command.args([
            "--exact",
            "server::tests::termination_drains_ready_responses_and_cuts_off_stalled_connections",
            "--nocapture",
        ]).env("HUB_DRAIN_TEST", mode).current_dir(&dir_path);
        if mode == "read" {
            command.env("HUB_STORE_PAUSE", "Before commit");
        }
        let mut process = Process::spawn(&mut command);
        let address = process.address();
        let status = support::status(address);
        let store_id = status["storeId"].as_str().unwrap();
        let mut socket = match mode {
            "slow" => {
                let socket = support::request(address, "/slow");
                process.after("Handling request");
                socket
            }
            "read" => {
                let mut socket = TcpStream::connect(address).unwrap();
                write!(
                    socket,
                    "POST /api/session HTTP/1.1\r\nHost: localhost:9000\r\n\
                     Origin: http://localhost:9000\r\nX-Envalley-Request: 1\r\n\
                     X-Envalley-Store: {store_id}\r\nContent-Type: application/json\r\n\
                     Content-Length: 1024\r\n\r\n{{"
                )
                .unwrap();
                process.after("Reading request");
                socket
            }
            _ => {
                let mut socket = support::request(address, "/large");
                socket.read_exact(&mut [0; 16]).unwrap();
                socket
            }
        };
        if mode == "read" {
            let change = create_team(address, store_id, &password);
            process.after("Before commit");
            drop(change);
        }
        let started = Instant::now();
        process.signal(Signal::TERM);
        process.after("Stopping");
        assert!(
            Store::open(&data)
                .err()
                .unwrap()
                .to_string()
                .contains("already in use")
        );
        if matches!(mode, "slow" | "read") {
            process
                .child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(&[1])
                .unwrap();
        }
        if mode == "slow" {
            let mut answer = String::new();
            socket.read_to_string(&mut answer).unwrap();
            assert!(answer.ends_with("finished"));
            assert!(process.wait().success());
        } else {
            children.push((process, socket, started, mode, data, status));
        }
    }
    for (mut child, _socket, start, mode, data, status) in children {
        let remaining = Duration::from_secs(10).saturating_sub(start.elapsed());
        assert!(child.wait_within(remaining).success());
        let wait = child.after("Network tasks stopped after ");
        println!("Stalled {mode} disconnected after {wait}");
        assert!(start.elapsed() < Duration::from_secs(10));
        let reopened = Store::open(&data).unwrap();
        assert_eq!(status["storeId"], reopened.status.store_id);
        if mode == "read" {
            let count: u32 = reopened
                .db
                .query_one(
                    "SELECT count(*) FROM spaces s JOIN access_events e ON e.space_id=s.id
                   WHERE s.name='Drain' AND e.action='create_team' AND e.result='allowed'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(count, 1);
        }
    }
}
