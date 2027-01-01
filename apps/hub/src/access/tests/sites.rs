use super::*;
use std::{
    fs::{self, DirBuilder, Permissions},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener, UnixStream},
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(2);

async fn info(listener: &UnixListener) -> UnixStream {
    timeout(LIMIT, async {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(conn.read_u8().await.unwrap());
        }
        assert!(bytes.starts_with(b"GET /v1.53/info HTTP/1.1\r\n"));
        conn
    })
    .await
    .unwrap()
}

async fn answer(conn: &mut UnixStream, engine: &str) {
    let body = json!({"ID":engine,"OSType":"linux","Architecture":"x86_64","NCPU":2,
        "MemTotal":2147483648u64,"CpuCfsPeriod":true,"CpuCfsQuota":true,
        "MemoryLimit":true,"Name":"synthetic-private-marker"})
    .to_string();
    conn.write_all(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
}

async fn register(store: &Installation, space: &str, profile: &str) -> (String, UnixListener) {
    let dir = store.root.path().join("data");
    let socket = store.root.path().join(profile);
    let listener = UnixListener::bind(&socket).unwrap();
    let files = dir.join("connections").join(profile);
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&files)
        .unwrap();
    let file = files.join("connection.json");
    fs::write(
        &file,
        json!({"transport":"unix","socket":socket,"guestRouteProvided":true,
        "expectedEngineId":profile})
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
    let body = json!({"spaceId":space,"profile":profile,"name":"Build","placement":"external"})
        .to_string();
    let (result, ()) = tokio::join!(Store::register_site(&dir, body.as_bytes()), async {
        answer(&mut info(&listener).await, profile).await
    });
    result.unwrap();
    let id = store
        .read_only()
        .query_one("SELECT id FROM sites WHERE profile=?", [profile], |row| {
            row.get(0)
        })
        .unwrap();
    (id, listener)
}

#[tokio::test]
async fn shutdown_cancels_engine_io_even_without_another_server_poll() {
    let store = Installation::new();
    let dir = store.root.path().join("data");
    let space: String = store
        .read_only()
        .query_one("SELECT id FROM spaces", [], |row| row.get(0))
        .unwrap();
    let (_, engine) = register(&store, &space, "engine").await;
    for mode in ["shutdown", "lost", "dropped", "startup_error"] {
        let hub = store.start();
        let access = hub.access.clone();
        let mut conn = info(&engine).await;
        let closed = async {
            let n = timeout(LIMIT, conn.read(&mut [0])).await.unwrap().unwrap();
            assert_eq!(n, 0);
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        if mode == "shutdown" {
            hub.stop();
            closed.await;
            assert!(Store::open(&dir).is_err());
            hub.shutdown().await.unwrap();
        } else {
            let server = crate::serve(listener, router(&hub), hub, std::future::pending(), || {
                if mode == "startup_error" {
                    anyhow::bail!("startup failed")
                }
                Ok(())
            });
            let mut server = Box::pin(server);
            if mode == "startup_error" {
                assert!(server.await.is_err());
                closed.await;
            } else {
                tokio::select! {
                    biased;
                    result=&mut server=>panic!("unexpected server exit: {result:?}"),
                    _=tokio::task::yield_now()=>{},
                }
                if mode == "lost" {
                    let result = access
                        .call(false, |_| -> super::super::contract::Result<()> {
                            panic!("simulate owner loss")
                        })
                        .await;
                    assert!(result.is_err());
                    closed.await;
                    assert!(Store::open(&dir).is_err());
                    assert!(server.await.is_err());
                } else {
                    drop(server);
                    closed.await;
                }
            }
        }
        Store::open(&dir).unwrap();
    }
    let count: i64 = store
        .read_only()
        .query_one("SELECT count(*) FROM access_events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);
}
