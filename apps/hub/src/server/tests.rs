use axum::{body::Body, extract::Request, routing::get};
use rustix::process::Signal;
use std::{
    env,
    io::{Read, Write},
    net::TcpStream,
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
        .route(
            "/large",
            get(|| async { Body::from(vec![0; 16 * 1024 * 1024]) }),
        )
        .layer(axum::middleware::from_fn(
            |req: Request, next: axum::middleware::Next| async move {
                if req.uri().path() == "/api/session" {
                    println!("Reading request");
                }
                next.run(req).await
            },
        ));
    println!("Listening on http://{address}");
    super::serve(listener, routes, hub, async move {
        term.recv().await;
        println!("Stopping");
        std::thread::spawn(move || {
            if std::io::stdin().read_exact(&mut [0]).is_ok() {
                release.notify_one();
            }
        });
    })
    .await
    .unwrap();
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
        Store::init(&data, "admin", &crate::security::secret()).unwrap();
        let mut process=Process::spawn(
            Command::new(env::current_exe().unwrap()).args(["--exact","server::tests::termination_drains_ready_responses_and_cuts_off_stalled_connections","--nocapture"])
            .env("HUB_DRAIN_TEST","1").current_dir(&dir_path));
        let address = process.address();
        let status = support::status(address);
        let mut socket = match mode {
            "slow" => {
                let socket = support::request(address, "/slow");
                process.after("Handling request");
                socket
            }
            "read" => {
                let mut socket = TcpStream::connect(address).unwrap();
                socket.write_all(b"POST /api/session HTTP/1.1\r\nHost: localhost:9000\r\nOrigin: http://localhost:9000\r\nX-Envalley-Request: 1\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n{").unwrap();
                process.after("Reading request");
                socket
            }
            _ => {
                let mut socket = support::request(address, "/large");
                socket.read_exact(&mut [0; 16]).unwrap();
                socket
            }
        };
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
        if mode == "slow" {
            process
                .child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(&[1])
                .unwrap();
            let mut answer = String::new();
            socket.read_to_string(&mut answer).unwrap();
            assert!(answer.ends_with("finished"));
            assert!(process.wait().success());
        } else {
            children.push((process, socket, started, mode, data, status));
        }
    }
    for (mut child, _socket, start, mode, data, status) in children {
        assert!(child.wait_within(Duration::from_secs(10)).success());
        let elapsed = start.elapsed();
        println!("Stalled {mode} disconnected after {elapsed:?}");
        assert!((Duration::from_secs(5)..Duration::from_secs(10)).contains(&elapsed));
        let reopened = Store::open(&data).unwrap();
        assert_eq!(status["storeId"], reopened.status.store_id);
    }
}
