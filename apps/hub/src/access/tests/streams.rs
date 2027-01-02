//! Exercises channel gates, revocation, expiry, capacity, and audit invariants
//! against the in-memory target directory.
use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Instant,
};

use super::*;
use crate::{
    access::{
        Access,
        channels::{ActiveChannel, ChannelKind, ClosedReceipt, Evidence, GatedIo, PendingChannel},
        contract::{self, NOT_FOUND, UNAVAILABLE},
    },
    security,
    targets::{FilePolicy, RunningGuest, TargetInput},
};
use rusqlite::{OptionalExtension, params};
use russh::keys::{
    HashAlg, PrivateKey, PublicKey,
    ssh_key::{SshSig, private::Ed25519Keypair},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex},
    sync::oneshot,
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(5);

trait TestStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> TestStream for T {}
type Ends = [Box<dyn TestStream>; 2];

#[derive(Clone)]
struct TestTarget {
    id: String,
    space: String,
    binding_id: String,
    instance_id: String,
    generation: u64,
    host_key: PublicKey,
    service_key: Arc<PrivateKey>,
}

fn gen_ed25519_key() -> PrivateKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    PrivateKey::from(Ed25519Keypair::from_seed(&seed))
}

fn make_running_guest(
    instance_id: String,
    generation: u64,
    host_key: PublicKey,
    service_key: Arc<PrivateKey>,
) -> RunningGuest {
    let mut roots = BTreeMap::new();
    roots.insert("work".into(), "/home/dev".into());
    RunningGuest {
        instance_id,
        generation,
        address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2222),
        os_user: "dev".into(),
        guest_host_key: host_key,
        service_key,
        files: Some(FilePolicy { uid: 1000, roots }),
        start_marker: None,
    }
}

async fn object(hub: &Hub, space: &str) -> TestTarget {
    let env_id = security::id();
    let instance_id = security::id();
    let host_key = gen_ed25519_key().public_key().clone();
    let service_key = Arc::new(gen_ed25519_key());
    let guest = make_running_guest(
        instance_id.clone(),
        1,
        host_key.clone(),
        service_key.clone(),
    );
    let binding_id = hub
        .set_target(
            space.into(),
            env_id.clone(),
            TargetInput::Running(Box::new(guest)),
        )
        .await
        .unwrap()
        .unwrap();
    TestTarget {
        id: env_id,
        space: space.into(),
        binding_id,
        instance_id,
        generation: 1,
        host_key,
        service_key,
    }
}

async fn bump_target(hub: &Hub, target: &mut TestTarget) {
    target.generation += 1;
    let new_host_key = gen_ed25519_key().public_key().clone();
    target.host_key = new_host_key.clone();
    let guest = make_running_guest(
        target.instance_id.clone(),
        target.generation,
        new_host_key,
        target.service_key.clone(),
    );
    target.binding_id = hub
        .set_target(
            target.space.clone(),
            target.id.clone(),
            TargetInput::Running(Box::new(guest)),
        )
        .await
        .unwrap()
        .unwrap();
}

async fn pending(
    hub: &Hub,
    client: &Client,
    target: &TestTarget,
) -> contract::Result<PendingChannel> {
    hub.access
        .pending_in_space(
            Evidence::Request {
                credentials: client.credentials(),
                membership_id: None,
            },
            target.space.clone(),
            target.id.clone(),
        )
        .await
}

struct Link {
    source: DuplexStream,
    peer: DuplexStream,
    task: tokio::task::JoinHandle<(io::Result<()>, ClosedReceipt)>,
    attempt: String,
}

async fn relay_one<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut reader: R,
    mut writer: W,
) -> io::Result<()> {
    let mut buffer = [0u8; 4096];
    loop {
        tokio::task::consume_budget().await;
        let n = reader.read(&mut buffer).await?;
        if n == 0 {
            return Ok(());
        }
        let mut remaining = &buffer[..n];
        while !remaining.is_empty() {
            tokio::task::consume_budget().await;
            let written = writer.write(remaining).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            remaining = &remaining[written..];
        }
        tokio::task::consume_budget().await;
        writer.flush().await?;
    }
}

async fn run_gated_relay(active: ActiveChannel, [a, b]: Ends) -> (io::Result<()>, ClosedReceipt) {
    let receipt = active.receipt();
    let gate = active.gate().clone();
    let holder = active.holder().clone();
    let (a_read, a_write) =
        tokio::io::split(GatedIo::for_active(a, gate.clone(), holder.clone(), None));
    let (b_read, b_write) = tokio::io::split(GatedIo::for_active(b, gate.clone(), holder, None));
    let mut stopped_fut = std::pin::pin!(gate.stopped());
    let result = tokio::select! {
        biased;
        _ = &mut stopped_fut => Ok(()),
        result = async {
            tokio::select! {
                res = relay_one(a_read, b_write) => res,
                res = relay_one(b_read, a_write) => res,
            }
        } => result,
    };
    (result, receipt)
}

fn activate_with_ends(
    pending: PendingChannel,
    access: &Access,
    observed: PublicKey,
    ends: Ends,
) -> impl Future<Output = contract::Result<(ActiveChannel, Ends)>> + use<'_> {
    let gate = pending.gate().clone();
    // Tie the pre-opened endpoints to the gate immediately at the call site,
    // before the future is polled, so expiry/stop/drop closes both ends right away.
    let owned = Arc::new(Mutex::new(gate.is_alive().then_some(ends)));
    let watcher_ends = owned.clone();
    let watcher_gate = gate.clone();
    let watcher = tokio::spawn(async move {
        watcher_gate.stopped().await;
        watcher_ends.lock().unwrap().take();
    });
    struct CancelDrop {
        gate: Arc<crate::access::channels::Gate>,
        owned: Arc<Mutex<Option<Ends>>>,
        watcher: tokio::task::JoinHandle<()>,
    }
    impl Drop for CancelDrop {
        fn drop(&mut self) {
            self.watcher.abort();
            if let Some(ends) = self.owned.lock().unwrap().take() {
                self.gate.stop("cancelled");
                drop(ends);
            }
        }
    }
    let guard = CancelDrop {
        gate,
        owned: owned.clone(),
        watcher,
    };
    async move {
        let active = pending.activate(access, observed).await?;
        let ends = guard.owned.lock().unwrap().take().ok_or(NOT_FOUND)?;
        guard.watcher.abort();
        Ok((active, ends))
    }
}

async fn opening(hub: &Hub, pending: PendingChannel, target: &TestTarget) -> Link {
    let (a, source) = duplex(64);
    let (b, peer) = duplex(64);
    let attempt = pending.attempt().to_owned();
    let (active, ends) = activate_with_ends(
        pending,
        &hub.access,
        target.host_key.clone(),
        [Box::new(a), Box::new(b)],
    )
    .await
    .unwrap();
    Link {
        source,
        peer,
        task: tokio::spawn(run_gated_relay(active, ends)),
        attempt,
    }
}

async fn link(hub: &Hub, user: &Client, target: &TestTarget) -> Link {
    opening(hub, pending(hub, user, target).await.unwrap(), target).await
}

impl Link {
    async fn exchange(&mut self) {
        timeout(DEADLINE, async {
            self.peer.write_all(b"back").await.unwrap();
            self.source.write_all(b"ping").await.unwrap();
            let mut chunk = [0; 4];
            self.source.read_exact(&mut chunk).await.unwrap();
            assert!(&chunk == b"back", "unexpected peer-to-source bytes");
            self.peer.read_exact(&mut chunk).await.unwrap();
            assert!(&chunk == b"ping", "unexpected source-to-peer bytes");
        })
        .await
        .unwrap()
    }
    async fn closed(mut self) -> ClosedReceipt {
        timeout(DEADLINE, async {
            let (_, receipt) = self.task.await.unwrap();
            for side in [&mut self.source, &mut self.peer] {
                assert!(side.write_all(b"after").await.is_err());
                assert_eq!(side.read(&mut [0]).await.unwrap(), 0);
            }
            receipt
        })
        .await
        .unwrap()
    }
}

fn endpoints() -> (Ends, [DuplexStream; 2]) {
    let (a, source) = duplex(1);
    let (b, peer) = duplex(1);
    ([Box::new(a), Box::new(b)], [source, peer])
}

async fn expect_eof(peers: [DuplexStream; 2]) {
    for mut side in peers {
        assert_eq!(
            timeout(DEADLINE, side.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}

async fn refused(
    hub: &Hub,
    pending: PendingChannel,
    target: &TestTarget,
    expected: contract::Error,
) {
    let (ends, peers) = endpoints();
    let result = activate_with_ends(pending, &hub.access, target.host_key.clone(), ends).await;
    assert!(matches!(result, Err(error) if error == expected));
    expect_eof(peers).await;
}

// Hold transport readiness after the relay has read its chunk, optionally
// accepting a prefix. A partial write must not authorize the remainder.
struct Slow {
    endpoint: DuplexStream,
    prefix: usize,
    paused: Option<oneshot::Sender<()>>,
    ready: Option<oneshot::Receiver<()>>,
}

impl AsyncRead for Slow {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.endpoint).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Slow {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.prefix > 0 {
            let n = self.prefix.min(data.len());
            let poll = Pin::new(&mut self.endpoint).poll_write(cx, &data[..n]);
            if let Poll::Ready(Ok(n)) = poll {
                self.prefix -= n;
            }
            return poll;
        }
        if let Some(paused) = self.paused.take() {
            let _ = paused.send(());
        }
        if let Some(ready) = &mut self.ready {
            if Pin::new(ready).poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.ready = None;
        }
        Pin::new(&mut self.endpoint).poll_write(cx, data)
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn slow(
    hub: &Hub,
    user: &Client,
    target: &TestTarget,
    prefix: usize,
) -> (Link, oneshot::Sender<()>) {
    let opening = pending(hub, user, target).await.unwrap();
    let attempt = opening.attempt().to_owned();
    let (a, mut source) = duplex(64);
    let (b, peer) = duplex(64);
    let (paused, blocked) = oneshot::channel();
    let (release, ready) = oneshot::channel();
    let slow = Slow {
        endpoint: b,
        prefix,
        paused: Some(paused),
        ready: Some(ready),
    };
    let (active, ends) = activate_with_ends(
        opening,
        &hub.access,
        target.host_key.clone(),
        [Box::new(a), Box::new(slow)],
    )
    .await
    .unwrap();
    let task = tokio::spawn(run_gated_relay(active, ends));
    source.write_all(b"marked payload").await.unwrap();
    timeout(DEADLINE, blocked).await.unwrap().unwrap();
    // Fill the upstream window while the marker is out of the local buffer.
    source.write_all(&[1; 64]).await.unwrap();
    (
        Link {
            source,
            peer,
            task,
            attempt,
        },
        release,
    )
}

async fn enrolled(hub: &Hub, password: &str) -> (Client, Client, String) {
    let visitor = Client::new(hub);
    let admin = visitor.login("admin", password).await;
    let team = admin.team("Team").await;
    let invitation = admin.invite(&team, "member", 1).await;
    let password = secret();
    visitor
        .create(
            "/invitations/accept",
            json!({"token":invite_code(&invitation),"password":password}),
        )
        .await;
    let member = visitor.login("member", &password).await;
    (admin, member, team)
}

async fn latency(client: &Client, path: &str, count: usize) -> Duration {
    let mut samples = Vec::new();
    for _ in 0..count {
        let start = Instant::now();
        timeout(DEADLINE, client.get(path)).await.unwrap();
        samples.push(start.elapsed());
    }
    samples.sort();
    samples[(95 * count).div_ceil(100) - 1]
}

#[tokio::test]
async fn exclusion_under_backpressure_stops_exact_grants_before_acknowledgement() {
    let store = Installation::new();
    let hub = store.start();
    let (a, b, team) = enrolled(&hub, &store.password).await;
    let team_path = format!("/spaces/{team}");
    let other = a.team("Other").await;
    let u_member = a
        .create(
            &format!("/admin/spaces/{other}/members"),
            json!({"login":"member","revision":1}),
        )
        .await;
    let admin_id = a.get("/me").await["actorId"].clone();
    let actor = b.get("/me").await["actorId"].clone();
    let personal = b.get("/spaces").await["items"][0].clone();
    let group = b.get(&team_path).await;
    let membership = field(&group, "membershipId");
    let primary = object(&hub, &team).await;
    let secondary = object(&hub, &other).await;
    let private = object(&hub, id(&personal)).await;
    let machine = a
        .create(
            &format!("/admin/spaces/{team}/automations"),
            json!({"name":"build","revision":3}),
        )
        .await;
    let machine_client = a.bearer(field(&machine, "token"));
    let first = b.issue(&group, "one").await;
    let second = b.issue(&group, "two").await;
    let t1 = b.bearer(field(&first, "token"));
    let t2 = b.bearer(field(&second, "token"));
    assert!(matches!(
        pending(&hub, &t1, &secondary).await,
        Err(NOT_FOUND)
    ));
    let mut controls = [
        link(&hub, &a, &primary).await,
        link(&hub, &b, &secondary).await,
        link(&hub, &b, &private).await,
        link(&hub, &machine_client, &primary).await,
    ];
    for control in &mut controls {
        control.exchange().await;
    }
    for user in [&a, &b, &t1] {
        assert!(matches!(
            hub.access
                .pending_in_space(
                    Evidence::Request {
                        credentials: user.credentials(),
                        membership_id: None,
                    },
                    team.clone(),
                    secondary.id.clone(),
                )
                .await,
            Err(NOT_FOUND)
        ));
    }
    assert!(matches!(pending(&hub, &a, &private).await, Err(NOT_FOUND)));
    let route = format!("/admin/spaces/{team}/members");
    let mut live = link(&hub, &b, &primary).await;
    a.call(
        "DELETE",
        &format!("{route}/{}", field(&u_member, "membershipId")),
        Value::Null,
        404,
    )
    .await;
    live.exchange().await;
    controls[1].exchange().await;
    let baseline = latency(&a, &team_path, 20).await;
    let (held, resume) = slow(&hub, &t1, &primary, 0).await;
    let (mut partial, release) = slow(&hub, &t2, &primary, 3).await;
    let p95 = latency(&a, &team_path, 100).await;
    // Create the pending attempt immediately before DELETE so its 30s open timer
    // cannot expire during the latency measurement loop above.
    let opening = pending(&hub, &b, &primary).await.unwrap();
    let pending_id = opening.attempt().to_owned();
    assert!(!opening.is_stopped());
    let start = Instant::now();
    let attempts = [
        live.attempt.clone(),
        held.attempt.clone(),
        partial.attempt.clone(),
        pending_id,
    ];
    let (ack, observed) = timeout(DEADLINE, async {
        a.delete(&format!("{route}/{membership}")).await;
        let ack = start.elapsed();
        assert!(opening.is_stopped());
        tokio::task::yield_now().await;
        assert!(live.source.write_all(b"after").await.is_err());
        // Both stalled streams must close independently of resuming their sinks.
        held.closed().await;
        let mut accepted = [0; 3];
        partial.peer.read_exact(&mut accepted).await.unwrap();
        assert!(&accepted == b"mar", "unexpected partial prefix bytes");
        partial.closed().await;
        assert!(resume.is_closed() && release.is_closed());
        let observed = live.closed().await;
        (ack, observed)
    })
    .await
    .unwrap();
    let closed = start.elapsed();
    println!(
        "20 baseline p95 {baseline:?}, 100 stalled p95 {p95:?}, revoked by {ack:?}, EOF observed at {closed:?}"
    );
    assert!(closed < DEADLINE && p95 < Duration::from_secs(1));
    assert!(matches!(pending(&hub, &b, &primary).await, Err(NOT_FOUND)));

    let new = a
        .create(&route, json!({"login":"member","revision":5}))
        .await;
    assert_ne!(field(&new, "membershipId"), membership);
    // A real observation can arrive after readmission. No other local
    // shutdown is promoted to a peer acknowledgement.
    observed.confirm(&hub.access).await.unwrap();
    refused(&hub, opening, &primary, NOT_FOUND).await;
    for client in [&t1, &t2] {
        client.call("GET", &team_path, Value::Null, 401).await;
    }
    let mut fresh = link(&hub, &b, &primary).await;
    fresh.exchange().await;
    for control in &mut controls {
        control.exchange().await;
    }
    a.delete(&format!(
        "{route}/{}",
        field(&a.get(&team_path).await, "membershipId")
    ))
    .await;
    a.call("GET", &team_path, Value::Null, 404).await;
    let [admin_link, other_link, personal_link, mut automation_link] = controls;
    admin_link.closed().await;
    assert_eq!(
        machine_client.get("/me").await["actorId"],
        machine["actorId"]
    );
    automation_link.exchange().await;
    a.create(&route, json!({"login":"admin","revision":7}))
        .await;
    a.delete(&format!(
        "/admin/spaces/{team}/automations/{}",
        field(&machine, "actorId")
    ))
    .await;
    automation_link.closed().await;
    fresh.exchange().await;
    hub.shutdown().await.unwrap();
    for channel in [fresh, other_link, personal_link] {
        channel.closed().await;
    }
    let db = store.read_only();
    let admin_id = admin_id.as_str().unwrap();
    let actor = actor.as_str().unwrap();
    // A wrong parent is attributed to the authoritative target without a grant.
    // An out-of-scope token on a foreign space fails at space-grant check before target lookup.
    for (who, kind, expected) in [
        (actor, "token", 1),
        (actor, "session", 1),
        (admin_id, "session", 1),
    ] {
        let denied: i64 = db
            .query_one(
                "SELECT count(*) FROM access_events WHERE action='pending' AND result='denied'
             AND reason='not_found' AND initiator=? AND credential_kind=?
             AND space_id=? AND target_id=? AND grant_id IS NULL",
                params![who, kind, secondary.space, secondary.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(denied, expected);
    }
    let out_of_scope_token: i64 = db
        .query_one(
            "SELECT count(*) FROM access_events WHERE action='pending' AND result='denied'
         AND reason='not_found' AND initiator=? AND credential_kind='token'
         AND space_id=? AND target_id IS NULL AND grant_id IS NULL",
            params![actor, secondary.space],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(out_of_scope_token, 1);
    assert!(db.prepare(
        "SELECT 1 FROM access_events WHERE action='pending' AND result='denied'
         AND reason='not_found' AND initiator=? AND space_id=? AND target_id IS NULL AND grant_id IS NULL"
    ).unwrap().exists(params![actor, primary.space]).unwrap());
    assert!(
        db.prepare(
            "SELECT 1 FROM access_events WHERE action='remove_member' AND initiator=?
        AND subject_id=? AND space_id=? AND target_id=? AND result='allowed'"
        )
        .unwrap()
        .exists(params![admin_id, actor, team, membership])
        .unwrap()
    );
    for (index, attempt) in attempts.iter().enumerate() {
        let actions = db
            .prepare(
                "SELECT action FROM access_events WHERE attempt_id=? AND initiator=? AND space_id=?
            AND grant_id=? AND result='allowed' ORDER BY sequence",
            )
            .unwrap()
            .query_map(params![attempt, actor, team, membership], |r| {
                r.get::<_, String>(0)
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        if index == 0 {
            assert_eq!(actions, ["pending", "open", "stop", "close", "confirmed"]);
        } else if index == 3 {
            assert_eq!(actions, ["pending", "stop", "close"]);
            assert!(
                db.prepare(
                    "SELECT 1 FROM access_events WHERE attempt_id=? AND action='stop'
                 AND result='allowed' AND reason='revoked'"
                )
                .unwrap()
                .exists(params![attempt])
                .unwrap()
            );
            assert!(
                db.prepare(
                    "SELECT 1 FROM access_events WHERE attempt_id=? AND action='open'
                 AND result='denied' AND initiator=? AND grant_id=?"
                )
                .unwrap()
                .exists(params![attempt, actor, membership])
                .unwrap()
            );
        } else {
            assert_eq!(actions, ["pending", "open", "stop", "close"]);
        }
    }
    for (record, expected_actor) in [
        (&first, actor),
        (&second, actor),
        (&machine, field(&machine, "actorId")),
    ] {
        assert!(db.prepare("SELECT 1 FROM access_events WHERE action='open' AND initiator=? AND credential_id=? AND space_id=?")
            .unwrap().exists(params![expected_actor,id(record),team]).unwrap());
    }
}

struct Challenge {
    registration: String,
    key: PublicKey,
    message: String,
}

impl Challenge {
    async fn start(hub: &Hub, key: &PublicKey) -> contract::Result<Self> {
        let key = crate::access::credentials::canonical_key(key.clone())?;
        let public = key.to_openssh().unwrap();
        let registration = hub
            .access
            .call(false, move |owner| {
                owner
                    .db
                    .query_row(
                        "SELECT id FROM ssh_keys WHERE public_key=? AND revoked_at IS NULL",
                        [public],
                        |r| r.get(0),
                    )
                    .optional()?
                    .ok_or_else(|| owner.deny(crate::audit::Event::new("ssh_proof"), NOT_FOUND))
            })
            .await?;
        Ok(Self {
            registration,
            key,
            message: secret(),
        })
    }

    fn sign(&self, client: &PrivateKey) -> SshSig {
        client
            .sign("access-test", HashAlg::Sha256, self.message.as_bytes())
            .unwrap()
    }

    async fn prove(
        self,
        hub: &Hub,
        signature: SshSig,
        target: &TestTarget,
    ) -> contract::Result<PendingChannel> {
        if self
            .key
            .verify("access-test", self.message.as_bytes(), &signature)
            .is_err()
        {
            return Err(hub
                .access
                .rejected("ssh_proof", contract::UNAUTHENTICATED)
                .await);
        }
        let proof = Evidence::Ssh {
            registration: self.registration,
            key: self.key.to_openssh().unwrap(),
        };
        hub.access
            .pending_by_binding(proof, target.binding_id.clone(), ChannelKind::Stream)
            .await
    }
}

async fn signed(hub: &Hub, key: &PrivateKey, target: &TestTarget) -> PendingChannel {
    let challenge = Challenge::start(hub, key.public_key()).await.unwrap();
    let signature = challenge.sign(key);
    challenge.prove(hub, signature, target).await.unwrap()
}

#[tokio::test]
async fn key_proofs_and_token_revocations_are_registration_specific() {
    let store = Installation::new();
    let hub = store.start();
    let (a, b, team) = enrolled(&hub, &store.password).await;
    let group = b.get(&format!("/spaces/{team}")).await;
    let personal = b.get("/spaces").await["items"][0].clone();
    let private = object(&hub, id(&personal)).await;
    let shared = object(&hub, &team).await;
    let actor = b.get("/me").await;
    let (first, second) = (gen_ed25519_key(), gen_ed25519_key());
    let register = |key: &PrivateKey| {
        b.create(
            "/me/ssh-keys",
            json!({"publicKey":key.public_key().to_openssh().unwrap()}),
        )
    };
    let registration = register(&first).await;
    register(&second).await;
    let wrong = Challenge::start(&hub, first.public_key()).await.unwrap();
    let signature = wrong.sign(&second);
    assert!(matches!(
        wrong.prove(&hub, signature, &shared).await,
        Err(contract::UNAUTHENTICATED)
    ));
    let late = Challenge::start(&hub, first.public_key()).await.unwrap();
    let late_proof = late.sign(&first);
    let mut device = first.public_key().clone();
    device.set_comment("device");
    let check = Challenge::start(&hub, &device).await.unwrap();
    let signature = check.sign(&first);
    let key_open = check.prove(&hub, signature, &shared).await.unwrap();
    let mut group_key = opening(&hub, signed(&hub, &first, &shared).await, &shared).await;
    let personal_key = opening(&hub, signed(&hub, &first, &private).await, &private).await;
    let mut control = opening(&hub, signed(&hub, &second, &shared).await, &shared).await;
    let mut second_private = opening(&hub, signed(&hub, &second, &private).await, &private).await;
    let mut browser = link(&hub, &b, &shared).await;
    let token = b.issue(&group, "team").await;
    let client = b.bearer(field(&token, "token"));
    let token_wait = pending(&hub, &client, &shared).await.unwrap();
    let mut api = link(&hub, &client, &shared).await;
    group_key.exchange().await;
    let attempt = group_key.attempt.clone();
    b.delete(&format!("/me/ssh-keys/{}", id(&registration)))
        .await;
    group_key.closed().await;
    personal_key.closed().await;
    assert!(key_open.is_stopped());
    let next = register(&first).await;
    assert_ne!(id(&next), id(&registration));
    assert!(matches!(
        late.prove(&hub, late_proof, &shared).await,
        Err(contract::UNAUTHENTICATED)
    ));
    refused(&hub, key_open, &shared, NOT_FOUND).await;
    let mut rekeyed = opening(&hub, signed(&hub, &first, &shared).await, &shared).await;
    api.exchange().await;
    b.delete(&format!("/me/tokens/{}", id(&token))).await;
    api.closed().await;
    refused(&hub, token_wait, &shared, NOT_FOUND).await;
    for link in [&mut browser, &mut control, &mut rekeyed] {
        link.exchange().await;
    }
    a.delete(&format!(
        "/admin/spaces/{team}/members/{}",
        field(&group, "membershipId")
    ))
    .await;
    for link in [browser, control, rekeyed] {
        link.closed().await;
    }
    second_private.exchange().await;
    hub.shutdown().await.unwrap();
    assert!(
        store
            .read_only()
            .prepare(
                "SELECT 1 FROM access_events WHERE action='ssh_proof' AND result='denied'
         AND initiator='anonymous' AND reason='unauthenticated' AND credential_id IS NULL"
            )
            .unwrap()
            .exists([])
            .unwrap()
    );
    assert!(store.read_only().prepare(
        "SELECT 1 FROM access_events WHERE attempt_id=? AND initiator=? AND credential_kind='ssh_key' AND credential_id=? AND action='open'"
    ).unwrap().exists(params![attempt,field(&actor,"actorId"),id(&registration)]).unwrap());
}

async fn pause(hub: &Hub) -> std::sync::mpsc::Sender<()> {
    let (release, wait) = std::sync::mpsc::channel();
    let (arrive, entered) = oneshot::channel();
    let access = hub.access.clone();
    tokio::spawn(async move {
        access
            .call(false, move |_| {
                let _ = arrive.send(());
                let _ = wait.recv_timeout(DEADLINE);
                Ok(())
            })
            .await
            .unwrap()
    });
    entered.await.unwrap();
    release
}

// Enqueue while the owner is paused. Retain the receiver only for tests
// that deliberately delay collection of a reply.
fn enqueue<T: Future>(future: T) -> Pin<Box<T>> {
    let mut request = Box::pin(future);
    assert!(
        request
            .as_mut()
            .poll(&mut Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    request
}

fn disconnect(future: impl Future) {
    drop(enqueue(future));
}

#[tokio::test]
async fn opening_timeout_covers_both_undelivered_replies() {
    let store = Installation::new();
    let (hub, time) = store.timed();
    let user = Client::new(&hub).login("admin", &store.password).await;
    let team = user.team("Team").await;
    let target = object(&hub, &team).await;
    let release = pause(&hub).await;
    let registering = enqueue(pending(&hub, &user, &target));
    release.send(()).unwrap();
    // The owner has sent its response but the adapter has not received it.
    assert_eq!(
        hub.access
            .call(false, |owner| Ok(owner.channels.len()))
            .await,
        Ok(1)
    );
    let resume = pause(&hub).await;
    time.advance(30, 30);
    let registration = registering.await;
    assert!(matches!(registration, Err(NOT_FOUND)));
    resume.send(()).unwrap();

    let ticket = pending(&hub, &user, &target).await.unwrap();
    let release = pause(&hub).await;
    let (ends, peers) = endpoints();
    let opening = enqueue(activate_with_ends(
        ticket,
        &hub.access,
        target.host_key.clone(),
        ends,
    ));
    release.send(()).unwrap();
    assert_eq!(
        hub.access
            .call(false, |owner| Ok(owner.channels.len()))
            .await,
        Ok(1)
    );
    time.advance(30, 30);
    // Cleanup must work even when the opener is never scheduled again.
    expect_eof(peers).await;
    assert!(matches!(opening.await, Err(NOT_FOUND)));

    // Delivery must also check the deadline before the next cleanup sweep.
    let ticket = pending(&hub, &user, &target).await.unwrap();
    let release = pause(&hub).await;
    let (ends, peers) = endpoints();
    let opening = enqueue(activate_with_ends(
        ticket,
        &hub.access,
        target.host_key.clone(),
        ends,
    ));
    release.send(()).unwrap();
    let resume = pause(&hub).await;
    time.advance(30, 30);
    assert!(matches!(opening.await, Err(NOT_FOUND)));
    expect_eof(peers).await;
    resume.send(()).unwrap();
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn cancellation_owns_both_ends_before_poll_and_during_the_opening_decision() {
    let store = Installation::new();
    let hub = store.start();
    let user = Client::new(&hub).login("admin", &store.password).await;
    let team = user.team("Team").await;
    let target = object(&hub, &team).await;

    let ticket = pending(&hub, &user, &target).await.unwrap();
    let (ends, peers) = endpoints();
    let release = pause(&hub).await;
    disconnect(activate_with_ends(
        ticket,
        &hub.access,
        target.host_key.clone(),
        ends,
    ));
    expect_eof(peers).await;
    release.send(()).unwrap();

    let ticket = pending(&hub, &user, &target).await.unwrap();
    let (ready, point) = oneshot::channel();
    let (release, resume) = std::sync::mpsc::channel();
    hub.access
        .call(false, move |owner| {
            owner.opening_pause = Some(Pause { ready, resume });
            Ok(())
        })
        .await
        .unwrap();
    let (ends, peers) = endpoints();
    let opening = enqueue(activate_with_ends(
        ticket,
        &hub.access,
        target.host_key.clone(),
        ends,
    ));
    timeout(DEADLINE, point).await.unwrap().unwrap();
    drop(opening);
    expect_eof(peers).await;
    release.send(()).unwrap();

    let ticket = pending(&hub, &user, &target).await.unwrap();
    let (ends, peers) = endpoints();
    let not_polled = activate_with_ends(ticket, &hub.access, target.host_key.clone(), ends);
    hub.stop();
    expect_eof(peers).await;
    drop(not_polled);
    hub.shutdown().await.unwrap();
    let db = store.read_only();
    assert!(
        !db.prepare("SELECT 1 FROM access_events WHERE action='open' AND result='allowed'")
            .unwrap()
            .exists([])
            .unwrap()
    );
    // Terminal `close` must always have the maximum sequence for its attempt_id
    // (no queued `open (denied, not_found)` may appear after `close`).
    assert!(
        !db.prepare(
            "SELECT 1 FROM access_events c
             JOIN access_events later
               ON later.attempt_id = c.attempt_id AND later.sequence > c.sequence
             WHERE c.action = 'close'"
        )
        .unwrap()
        .exists([])
        .unwrap(),
        "close event must remain strictly terminal for every attempt_id"
    );
}

#[tokio::test]
async fn a_simultaneous_opening_timeout_still_expires_the_whole_session() {
    let store = Installation::new();
    let (hub, time) = store.timed();
    let user = Client::new(&hub).login("admin", &store.password).await;
    let team = user.team("Team").await;
    let target = object(&hub, &team).await;
    let (channel, release) = slow(&hub, &user, &target, 0).await;
    let ticket = pending(&hub, &user, &target).await.unwrap();
    let resume = pause(&hub).await;
    time.advance(43200, 30);
    let (ends, peers) = endpoints();
    let opening = activate_with_ends(ticket, &hub.access, target.host_key.clone(), ends);
    time.advance(-43200, 0);
    release.send(()).unwrap();
    channel.closed().await;
    expect_eof(peers).await;
    resume.send(()).unwrap();
    assert!(matches!(opening.await, Err(NOT_FOUND)));
    user.call("GET", "/session", Value::Null, 401).await;
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn cleanup_survives_full_queues_and_lost_replies_without_another_request() {
    let store = Installation::new();
    let (hub, _time) = store.timed();
    let user = Client::new(&hub).login("admin", &store.password).await;
    let team = user.team("Team").await;
    let target = object(&hub, &team).await;
    let db = store.read_only();
    for generation in 1..=2 {
        let mut tickets = Vec::new();
        for _ in 0..128 {
            tickets.push(pending(&hub, &user, &target).await.unwrap());
        }
        assert!(matches!(
            pending(&hub, &user, &target).await,
            Err(UNAVAILABLE)
        ));
        let resume = pause(&hub).await;
        for (priority, limit) in [(true, 16), (false, 128)] {
            for _ in 0..limit {
                disconnect(hub.access.call(priority, |_| Ok(())));
            }
            assert_eq!(
                hub.access.call(priority, |_| Ok(())).await,
                Err(UNAVAILABLE)
            );
        }
        drop(tickets);
        resume.send(()).unwrap();
        timeout(DEADLINE, async {
            while db
                .query_one(
                    "SELECT count(*) FROM access_events WHERE action='close'",
                    [],
                    |r| r.get::<_, u32>(0),
                )
                .unwrap()
                < generation * 128
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    let resume = pause(&hub).await;
    disconnect(pending(&hub, &user, &target));
    resume.send(()).unwrap();
    // An ordered read observes release of the unclaimed response.
    assert_eq!(
        hub.access
            .call(false, |owner| Ok(owner.channels.len()))
            .await,
        Ok(0)
    );
    let token = user
        .issue(&user.get(&format!("/spaces/{team}")).await, "lost response")
        .await;
    let api = user.bearer(field(&token, "token"));
    let resume = pause(&hub).await;
    disconnect(user.delete(&format!("/me/tokens/{}", id(&token))));
    resume.send(()).unwrap();
    assert!(
        user.get("/me/tokens").await["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    api.call("GET", "/me", Value::Null, 401).await;
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn the_final_transport_step_checks_both_clocks_even_while_the_owner_is_paused() {
    for by_wall_time in [true, false] {
        let store = Installation::new();
        let (hub, time) = store.timed();
        let visitor = Client::new(&hub);
        let user = visitor.login("admin", &store.password).await;
        let team = user.team("Team").await;
        let primary = object(&hub, &team).await;
        let (one, release_one) = slow(&hub, &user, &primary, 0).await;
        let (two, release_two) = slow(&hub, &user, &primary, 0).await;
        time.advance(3600, 3600);
        let newer = visitor.login("admin", &store.password).await;
        let mut unrelated = link(&hub, &newer, &primary).await;
        let resume = pause(&hub).await;
        if by_wall_time {
            time.advance(39600, 0);
        } else {
            time.advance(-600, 39600);
        }
        release_one.send(()).unwrap();
        one.closed().await;
        if by_wall_time {
            time.advance(-39600, 0);
        }
        release_two.send(()).unwrap();
        two.closed().await;
        unrelated.exchange().await;
        resume.send(()).unwrap();
        user.call("GET", "/session", Value::Null, 401).await;
        newer.get("/session").await;
        hub.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn pending_timeout_target_replacement_and_idle_expiry() {
    let store = Installation::new();
    let (hub, time) = store.timed();
    let user = Client::new(&hub).login("admin", &store.password).await;
    let team = user.team("Team").await;
    let mut target = object(&hub, &team).await;
    let late = pending(&hub, &user, &target).await.unwrap();
    time.advance(30, 30);
    timeout(DEADLINE, late.stopped()).await.unwrap();
    refused(&hub, late, &target, NOT_FOUND).await;
    let replaced = pending(&hub, &user, &target).await.unwrap();
    bump_target(&hub, &mut target).await;
    assert!(replaced.is_stopped());
    refused(&hub, replaced, &target, NOT_FOUND).await;
    let outdated = pending(&hub, &user, &target).await.unwrap();
    let old = link(&hub, &user, &target).await;
    let mismatch = pending(&hub, &user, &target).await.unwrap();
    let other = object(&hub, &team).await;
    refused(&hub, mismatch, &other, NOT_FOUND).await;
    bump_target(&hub, &mut target).await;
    assert!(outdated.is_stopped());
    old.closed().await;
    refused(&hub, outdated, &target, NOT_FOUND).await;
    let mut current = link(&hub, &user, &target).await;
    current.exchange().await;
    time.advance(43170, 43170);
    current.closed().await;
    user.call("GET", "/session", Value::Null, 401).await;
    hub.shutdown().await.unwrap();
}

async fn log_writable(hub: &Hub, enabled: bool) {
    hub.access
        .call(false, move |owner| {
            let sql = if enabled {
                "DROP TRIGGER temp.stop_audit"
            } else {
                "CREATE TEMP TRIGGER stop_audit BEFORE INSERT ON main.access_events
             BEGIN SELECT RAISE(FAIL,'test audit denial'); END;"
            };
            owner.db.execute_batch(sql)?;
            Ok(())
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn failed_audit_blocks_access_and_durable_changes_but_never_traps_a_session() {
    let store = Installation::new();
    let (hub, time) = store.timed();
    let (a, b, team) = enrolled(&hub, &store.password).await;
    let visitor = Client::new(&hub);
    let expired = visitor.login("admin", &store.password).await;
    time.advance(60, 60);
    let second = visitor.login("admin", &store.password).await;
    let target = object(&hub, &team).await;
    let b_space = b.get(&format!("/spaces/{team}")).await;
    let membership = field(&b_space, "membershipId");
    let path = format!("/admin/spaces/{team}/members/{membership}");
    let doomed = link(&hub, &b, &target).await;
    let active = link(&hub, &a, &target).await;
    let expiring = link(&hub, &expired, &target).await;
    let mut control = link(&hub, &second, &target).await;
    let waiting = pending(&hub, &a, &target).await.unwrap();
    let denied = pending(&hub, &second, &target).await.unwrap();
    log_writable(&hub, false).await;
    second.call("GET", "/spaces", Value::Null, 503).await;
    refused(&hub, denied, &target, UNAVAILABLE).await;
    assert!(matches!(pending(&hub, &b, &target).await, Err(UNAVAILABLE)));
    a.call("DELETE", &path, Value::Null, 503).await;
    doomed.closed().await;
    a.delete("/session").await;
    active.closed().await;
    assert!(waiting.is_stopped());
    log_writable(&hub, true).await;
    a.call("GET", "/session", Value::Null, 401).await;
    second.get("/session").await;
    assert_eq!(b.get(&format!("/spaces/{team}")).await, b_space);
    // The failed transaction left the grant in place. Only a fresh opening works.
    let mut reopened = link(&hub, &b, &target).await;
    reopened.exchange().await;
    log_writable(&hub, false).await;
    time.advance(43140, 43140);
    expiring.closed().await;
    control.exchange().await;
    log_writable(&hub, true).await;
    expired.call("GET", "/session", Value::Null, 401).await;
    second.get("/session").await;
    second.delete(&path).await;
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn worker_loss_stops_the_server_and_both_phases_without_unlocking_early() {
    use std::{env, path::Path, process::Command};

    if env::var_os("HUB_LOSS_TEST").is_none() {
        let root = tempfile::tempdir().unwrap();
        let (_reader, writer) = crate::support::full_pipe();
        let mut process=crate::support::Process::spawn(
            Command::new(env::current_exe().unwrap()).args(["--exact","access::tests::streams::worker_loss_stops_the_server_and_both_phases_without_unlocking_early","--nocapture"])
            .env("HUB_LOSS_TEST","1").current_dir(root.path()).stderr(writer));
        process.after("Owner failed, server stopped");
        assert_eq!(process.wait().code(), Some(1));
        Store::open(&root.path().join("store")).unwrap();
        return;
    }
    crate::install_panic_handler();
    let dir = Path::new("store");
    let password = secret();
    Store::init(dir, "admin", &password).unwrap();
    let hub = Hub::start(Store::open(dir).unwrap(), ORIGIN).unwrap();
    let client = Client::new(&hub).login("admin", &password).await;
    let team = client.team("Team").await;
    let target = object(&hub, &team).await;
    let mut live = link(&hub, &client, &target).await;
    live.exchange().await;
    let ticket = pending(&hub, &client, &target).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let access = hub.access.clone();
    let server = crate::serve(listener, router(&hub), hub, std::future::pending(), || {
        Ok(())
    });
    tokio::pin!(server);
    tokio::select! {
        result=&mut server=>panic!("Server stopped before the test: {result:?}"),
        result=tokio::task::spawn_blocking(move||crate::support::status(addr))=>{
            assert!(result.unwrap()["runId"].is_string());
        }
    }
    // Hold off polling the server between the worker failure and shutdown.
    let result = access
        .call(false, |_| -> contract::Result<()> {
            panic!("Simulated owner loss")
        })
        .await;
    assert_eq!(result, Err(UNAVAILABLE));
    timeout(DEADLINE, ticket.stopped()).await.unwrap();
    live.closed().await;
    assert!(
        Store::open(dir)
            .err()
            .unwrap()
            .to_string()
            .contains("already in use")
    );
    assert!(timeout(DEADLINE, server).await.unwrap().is_err());
    assert!(tokio::net::TcpStream::connect(addr).await.is_err());
    println!("Owner failed, server stopped");
    std::process::exit(1)
}

#[tokio::test]
async fn password_change_stops_all_session_channels_but_not_tokens_or_keys() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let first = visitor.login("admin", &store.password).await;
    let second = visitor.login("admin", &store.password).await;
    let personal = &first.get("/spaces").await["items"][0];
    let target = object(&hub, id(personal)).await;
    let token = first.issue(personal, "cli").await;
    let key = gen_ed25519_key();
    first
        .create(
            "/me/ssh-keys",
            json!({"publicKey":key.public_key().to_openssh().unwrap()}),
        )
        .await;
    let mut cli = link(&hub, &visitor.bearer(field(&token, "token")), &target).await;
    let mut ssh = opening(&hub, signed(&hub, &key, &target).await, &target).await;
    let mut channels = Vec::new();
    for session in [&first, &second] {
        let mut live = link(&hub, session, &target).await;
        live.exchange().await;
        channels.push((live, pending(&hub, session, &target).await.unwrap()));
    }
    first
        .call(
            "PUT",
            "/me/password",
            json!({"currentPassword":store.password,"newPassword":secret()}),
            204,
        )
        .await;
    for (live, ticket) in channels {
        assert!(ticket.is_stopped());
        live.closed().await;
        refused(&hub, ticket, &target, NOT_FOUND).await;
    }
    cli.exchange().await;
    ssh.exchange().await;
    hub.shutdown().await.unwrap();
    cli.closed().await;
    ssh.closed().await;
}

#[tokio::test]
async fn expiry_during_open_audit_yields_a_single_denial_and_no_transport() {
    let store = Installation::new();
    let (hub, time) = store.timed();
    let client = Client::new(&hub).login("admin", &store.password).await;
    let team = client.team("Studio").await;
    let target = object(&hub, &team).await;
    let mut attempts = Vec::new();
    for delay in [30, 1] {
        if delay == 1 {
            time.advance(43169, 43169);
        }
        let ticket = pending(&hub, &client, &target).await.unwrap();
        attempts.push(ticket.attempt().to_owned());
        let (ready, point) = oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        hub.access
            .call(false, move |owner| {
                owner.opening_pause = Some(Pause { ready, resume });
                Ok(())
            })
            .await
            .unwrap();
        let (ends, peers) = endpoints();
        let (access, observed) = (hub.access.clone(), target.host_key.clone());
        let opened = tokio::spawn(async move {
            activate_with_ends(ticket, &access, observed, ends)
                .await
                .map(|_| ())
        });
        timeout(DEADLINE, point).await.unwrap().unwrap();
        time.advance(delay, delay as u64);
        release.send(()).unwrap();
        assert!(matches!(opened.await.unwrap(), Err(NOT_FOUND)));
        expect_eof(peers).await;
    }
    hub.shutdown().await.unwrap();
    let db = store.read_only();
    for attempt in attempts {
        let result: String = db
            .query_one(
                "SELECT result FROM access_events WHERE attempt_id=? AND action='open'",
                [attempt],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(result, "denied");
    }
}

#[tokio::test]
async fn queued_open_owns_no_transport_after_a_priority_logout() {
    let store = Installation::new();
    let hub = store.start();
    let client = Client::new(&hub).login("admin", &store.password).await;
    let team = client.team("Studio").await;
    let target = object(&hub, &team).await;
    let pending = pending(&hub, &client, &target).await.unwrap();
    let attempt = pending.attempt().to_owned();
    let (ends, peers) = endpoints();
    let release = pause(&hub).await;
    // The first pass picks up logout and a normal job. Stop the next
    // normal job just after cleanup, with activate still in the queue.
    disconnect(hub.access.call(false, |_| Ok(())));
    let (ready, point) = oneshot::channel();
    let (proceed, resume) = std::sync::mpsc::channel();
    disconnect(hub.access.call(false, move |_| {
        Pause { ready, resume }.wait();
        Ok(())
    }));
    let opening = enqueue(activate_with_ends(
        pending,
        &hub.access,
        target.host_key.clone(),
        ends,
    ));
    disconnect(client.delete("/session"));
    release.send(()).unwrap();
    timeout(DEADLINE, point).await.unwrap().unwrap();
    assert!(store.read_only().prepare(
        "SELECT 1 FROM access_events WHERE attempt_id=? AND action='stop' AND reason='revoked'"
    ).unwrap().exists([attempt]).unwrap());
    expect_eof(peers).await;
    proceed.send(()).unwrap();
    assert!(matches!(opening.await, Err(NOT_FOUND)));
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn shutdown_closes_both_phases_while_the_owner_is_busy() {
    let store = Installation::new();
    let hub = store.start();
    let client = Client::new(&hub).login("admin", &store.password).await;
    let team = client.team("Studio").await;
    let target = object(&hub, &team).await;
    let mut live = link(&hub, &client, &target).await;
    live.exchange().await;
    let waiting = pending(&hub, &client, &target).await.unwrap();
    let release = pause(&hub).await;
    hub.stop();
    assert!(waiting.is_stopped());
    live.closed().await;
    release.send(()).unwrap();
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn mass_expiry_closes_every_channel_before_writing_any_events() {
    let store = Installation::new();
    let (hub, time) = store.timed();
    let visitor = Client::new(&hub);
    let first = visitor.login("admin", &store.password).await;
    let team = first.team("Studio").await;
    let target = object(&hub, &team).await;
    let mut links = vec![link(&hub, &first, &target).await];
    for _ in 0..3 {
        let session = visitor.login("admin", &store.password).await;
        links.push(link(&hub, &session, &target).await);
    }
    // Hold only the writer lock. The clock sweep must not wait for SQLite
    // between closing two endpoints of different sessions.
    let mut db = Connection::open(store.root.path().join("data/hub.sqlite3")).unwrap();
    let hold = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    time.advance(43200, 43200);
    timeout(Duration::from_secs(2), async {
        for channel in links {
            channel.closed().await;
        }
    })
    .await
    .unwrap();
    hold.rollback().unwrap();
    hub.shutdown().await.unwrap();
    let count: i64 = db
        .query_one(
            "SELECT count(*) FROM access_events WHERE action='expire'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 4);
}

#[tokio::test]
async fn uncertain_commit_stops_the_owner_and_leaves_one_durable_outcome() {
    let store = Installation::new();
    let dir = store.root.path().join("data");
    let hub = store.start();
    let visitor = Client::new(&hub);
    let user = visitor.login("admin", &store.password).await;
    let team = user.team("Team").await;
    let target = object(&hub, &team).await;
    let space = user.get(&format!("/spaces/{team}")).await;
    let token = user.issue(&space, "CLI").await;
    let bearer = visitor.bearer(field(&token, "token"));
    let live = link(&hub, &user, &target).await;
    let revoked = link(&hub, &bearer, &target).await;
    let access = hub.access.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = crate::serve(listener, router(&hub), hub, std::future::pending(), || {
        Ok(())
    });
    tokio::pin!(server);
    tokio::select! {
        result = &mut server => panic!("Server stopped before the test: {result:?}"),
        result = tokio::task::spawn_blocking(move || crate::support::status(addr)) => {
            assert!(result.unwrap()["runId"].is_string());
        }
    }

    access
        .call(false, |owner| {
            owner.lose_commit_result = true;
            Ok(())
        })
        .await
        .unwrap();
    let (ready, ready_rx) = oneshot::channel();
    let (release, resume) = std::sync::mpsc::channel();
    disconnect(access.call(false, move |_| {
        Pause { ready, resume }.wait();
        Ok(())
    }));
    timeout(DEADLINE, ready_rx).await.unwrap().unwrap();
    let token_path = format!("/me/tokens/{}", id(&token));
    let deletion = enqueue(user.call("DELETE", &token_path, Value::Null, 503));
    let extra_priority = enqueue(access.call(true, |_| Ok("unexpected priority")));
    let denied = enqueue(access.call(false, |_| Ok("unexpected command")));
    let extra_ordinary = enqueue(access.call(false, |_| Ok("unexpected ordinary")));
    release.send(()).unwrap();
    assert_eq!(
        timeout(DEADLINE, deletion).await.unwrap()["error"],
        "unavailable"
    );
    assert_eq!(
        timeout(DEADLINE, extra_priority).await.unwrap(),
        Err(UNAVAILABLE)
    );
    assert_eq!(timeout(DEADLINE, denied).await.unwrap(), Err(UNAVAILABLE));
    assert_eq!(
        timeout(DEADLINE, extra_ordinary).await.unwrap(),
        Err(UNAVAILABLE)
    );
    revoked.closed().await;
    live.closed().await;
    assert!(timeout(DEADLINE, server).await.unwrap().is_err());
    assert!(tokio::net::TcpStream::connect(addr).await.is_err());
    let reopened = Store::open(&dir).unwrap();
    let revoked_at: Option<i64> = reopened
        .db
        .query_one(
            "SELECT revoked_at FROM tokens WHERE id=?",
            [id(&token)],
            |r| r.get(0),
        )
        .unwrap();
    assert!(revoked_at.is_some());
    let outcomes = reopened
        .db
        .prepare("SELECT result FROM access_events WHERE action='revoke_token' AND target_id=? ORDER BY sequence")
        .unwrap()
        .query_map([id(&token)], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(outcomes, ["allowed"]);
    let hub = Hub::start(reopened, ORIGIN).unwrap();
    let visitor = Client::new(&hub);
    visitor
        .bearer(field(&token, "token"))
        .call("GET", "/me", Value::Null, 401)
        .await;
    visitor
        .login("admin", &store.password)
        .await
        .get(&format!("/spaces/{team}"))
        .await;
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn revocation_stops_late_and_live_handoffs_before_commit() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let user = visitor.login("admin", &store.password).await;
    let team = user.team("Team").await;
    let target = object(&hub, &team).await;
    let space = user.get(&format!("/spaces/{team}")).await;
    let token = user.issue(&space, "CLI").await;
    let bearer = visitor.bearer(field(&token, "token"));
    let mut control = link(&hub, &user, &target).await;
    let live = link(&hub, &bearer, &target).await;
    let ticket = pending(&hub, &bearer, &target).await.unwrap();
    let (ends, peers) = endpoints();
    let resume = pause(&hub).await;
    let opening = enqueue(activate_with_ends(
        ticket,
        &hub.access,
        target.host_key.clone(),
        ends,
    ));
    resume.send(()).unwrap();

    // This ordinary command runs after the opening reply was sent. Leave
    // that reply unread until the owner is about to commit the revocation.
    let (ready, point) = oneshot::channel();
    let (release, resume) = std::sync::mpsc::channel();
    hub.access
        .call(false, move |owner| {
            owner.commit_pause = Some(Pause { ready, resume });
            Ok(())
        })
        .await
        .unwrap();
    let path = format!("/me/tokens/{}", id(&token));
    let deletion = enqueue(user.delete(&path));
    timeout(DEADLINE, point).await.unwrap().unwrap();
    expect_eof(peers).await;
    assert!(matches!(opening.await, Err(NOT_FOUND)));
    live.closed().await;
    control.exchange().await;
    release.send(()).unwrap();
    deletion.await;
    control.exchange().await;
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn short_ready_writes_yield_to_other_work_within_one_chunk() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct ByteSink(Arc<AtomicUsize>);
    impl AsyncRead for ByteSink {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for ByteSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            assert!(!data.is_empty());
            self.0.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Ok(1))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let store = Installation::new();
    let hub = store.start();
    let user = Client::new(&hub).login("admin", &store.password).await;
    let team = user.team("Team").await;
    let target = object(&hub, &team).await;
    let ticket = pending(&hub, &user, &target).await.unwrap();
    let (source, mut peer) = duplex(4096);
    peer.write_all(&[1; 4096]).await.unwrap();
    let bytes = Arc::new(AtomicUsize::new(0));
    let ends: Ends = [Box::new(source), Box::new(ByteSink(bytes.clone()))];
    let (relay, ends) = activate_with_ends(ticket, &hub.access, target.host_key.clone(), ends)
        .await
        .unwrap();
    // Start with a fresh task budget. The second branch must be polled
    // after the writer starts but before all 4096 ready writes finish.
    let task = tokio::spawn(async move {
        let ((result, _), progress) = tokio::join!(biased;
            run_gated_relay(relay, ends),
            async {
                let progress = bytes.load(Ordering::Relaxed);
                drop(peer);
                progress
            }
        );
        result.unwrap();
        assert!((1..4096).contains(&progress));
        assert_eq!(bytes.load(Ordering::Relaxed), 4096);
    });
    timeout(DEADLINE, task).await.unwrap().unwrap();
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn continuous_forward_stream_does_not_starve_reverse_direction() {
    use std::{
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

    // Always-ready forward source (0 -> 1) paired with duplex reverse path (1 -> 0).
    // Under a biased select preferring relay(0), relay(0) would never return Pending
    // and relay(1) would starve indefinitely.
    struct AlwaysReadForward {
        reverse_sink: DuplexStream,
        reads: Arc<AtomicUsize>,
    }
    impl AsyncRead for AlwaysReadForward {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let len = buf.remaining().min(4096);
            buf.put_slice(&vec![b'f'; len]);
            self.reads.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for AlwaysReadForward {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.reverse_sink).poll_write(cx, data)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.reverse_sink).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.reverse_sink).poll_shutdown(cx)
        }
    }

    struct AlwaysSinkForward {
        reverse_src: DuplexStream,
    }
    impl AsyncRead for AlwaysSinkForward {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.reverse_src).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for AlwaysSinkForward {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let store = Installation::new();
    let hub = store.start();
    let user = Client::new(&hub).login("admin", &store.password).await;
    let team = user.team("Team").await;
    let target = object(&hub, &team).await;
    let ticket = pending(&hub, &user, &target).await.unwrap();
    let (reverse_sink, mut peer0) = duplex(1024);
    let (reverse_src, mut peer1) = duplex(1024);
    let reads = Arc::new(AtomicUsize::new(0));
    peer1.write_all(b"reverse-ok").await.unwrap();
    let end0 = AlwaysReadForward {
        reverse_sink,
        reads: reads.clone(),
    };
    let end1 = AlwaysSinkForward { reverse_src };
    let (relay, ends) = activate_with_ends(
        ticket,
        &hub.access,
        target.host_key.clone(),
        [Box::new(end0), Box::new(end1)],
    )
    .await
    .unwrap();
    let run = tokio::spawn(run_gated_relay(relay, ends));
    let mut got = [0u8; 10];
    timeout(DEADLINE, peer0.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert!(&got == b"reverse-ok", "unexpected reverse relay bytes");
    // Forward direction remained continuously ready alongside reverse progress.
    assert!(reads.load(Ordering::Relaxed) > 0);
    hub.stop();
    let (result, _) = timeout(DEADLINE, run).await.unwrap().unwrap();
    assert!(result.is_ok());
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn pending_audit_failure_and_rejected_activate_leave_no_phantom_events_or_open_ends() {
    let store = Installation::new();
    let hub = store.start();
    let user = Client::new(&hub).login("admin", &store.password).await;
    let team = user.team("Team").await;
    let target = object(&hub, &team).await;

    // 1. Transient audit failure on pending must not register or emit stop/close.
    // Restrict the trigger strictly to pending/allowed so any phantom stop/close
    // would be written and caught below.
    hub.access
        .call(false, |owner| {
            owner.db.execute_batch(
                "CREATE TEMP TRIGGER block_pending BEFORE INSERT ON access_events
                 WHEN NEW.action = 'pending' AND NEW.result = 'allowed'
                 BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    assert!(matches!(
        pending(&hub, &user, &target).await,
        Err(UNAVAILABLE)
    ));
    hub.access
        .call(false, |owner| {
            owner.db.execute_batch("DROP TRIGGER block_pending;")?;
            assert_eq!(owner.channels.len(), 0);
            Ok(())
        })
        .await
        .unwrap();
    user.get("/me").await;
    let phantom: i64 = hub
        .access
        .call(false, |owner| {
            Ok(owner.db.query_one(
                "SELECT count(*) FROM access_events WHERE action IN ('stop', 'close')",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(phantom, 0);

    // 2. Lost commit ack on pending writes only the committed allow, no contradictory deny or stop/close.
    let before: i64 = hub
        .access
        .call(false, |owner| {
            owner.lose_commit_result = true;
            Ok(owner
                .db
                .query_one("SELECT max(sequence) FROM access_events", [], |r| r.get(0))?)
        })
        .await
        .unwrap();
    assert!(matches!(
        pending(&hub, &user, &target).await,
        Err(UNAVAILABLE)
    ));
    hub.access
        .call(false, move |owner| {
            owner.lose_commit_result = false;
            assert_eq!(owner.channels.len(), 0);
            let mut stmt = owner.db.prepare(
                "SELECT action, result FROM access_events WHERE sequence > ? ORDER BY sequence",
            )?;
            let rows = stmt
                .query_map([before], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(rows, [("pending".to_owned(), "allowed".to_owned())]);
            Ok(())
        })
        .await
        .unwrap();

    // 3. Rejected activate closes attached ends immediately and frees the slot once the holder drops.
    let ticket = pending(&hub, &user, &target).await.unwrap();
    let held_slot = ticket.holder().clone();
    let (ends, peers) = endpoints();
    let wrong_key = gen_ed25519_key().public_key().clone();
    let resume = pause(&hub).await;
    let opening = enqueue(activate_with_ends(ticket, &hub.access, wrong_key, ends));
    resume.send(()).unwrap();
    // While the local SlotHolder is still alive, endpoints are already closed
    // (stop emitted), and the slot remains accounted until the holder drops.
    expect_eof(peers).await;
    assert!(matches!(opening.await, Err(NOT_FOUND)));
    hub.access
        .call(false, |owner| {
            assert_eq!(owner.channels.len(), 1);
            Ok(())
        })
        .await
        .unwrap();
    drop(held_slot);
    hub.access
        .call(false, |owner| {
            assert_eq!(owner.channels.len(), 0);
            Ok(())
        })
        .await
        .unwrap();
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn buffered_stream_flushes_short_messages_and_stops_during_pending_flush() {
    use std::{
        pin::Pin,
        sync::Arc,
        task::{Context, Poll},
    };
    use tokio::{
        io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
        sync::Notify,
    };

    struct BufferedEnd {
        inner: DuplexStream,
        buf: Vec<u8>,
        block_flush: Option<Arc<Notify>>,
    }
    impl AsyncRead for BufferedEnd {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for BufferedEnd {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.buf.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if let Some(notify) = self.block_flush.take() {
                notify.notify_one();
                self.block_flush = Some(notify);
                return Poll::Pending;
            }
            while !self.buf.is_empty() {
                let this = &mut *self;
                match Pin::new(&mut this.inner).poll_write(cx, &this.buf) {
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Poll::Ready(Ok(n)) => {
                        this.buf.drain(..n);
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    let store = Installation::new();
    let hub = store.start();
    let user = Client::new(&hub).login("admin", &store.password).await;
    let team = user.team("Team").await;
    let target = object(&hub, &team).await;

    // 1. Short message delivered across a buffered writer that requires poll_flush.
    let ticket = pending(&hub, &user, &target).await.unwrap();
    let (end0, mut peer0) = duplex(1024);
    let (end1, mut peer1) = duplex(1024);
    let buffered = BufferedEnd {
        inner: end1,
        buf: Vec::new(),
        block_flush: None,
    };
    let (relay, ends) = activate_with_ends(
        ticket,
        &hub.access,
        target.host_key.clone(),
        [Box::new(end0), Box::new(buffered)],
    )
    .await
    .unwrap();
    let run = tokio::spawn(run_gated_relay(relay, ends));
    peer0.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    timeout(DEADLINE, peer1.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert!(&got == b"ping", "unexpected flushed relay bytes");
    drop((peer0, peer1));
    let _ = timeout(DEADLINE, run).await.unwrap().unwrap();

    // 2. Revocation stops relay promptly while poll_flush is pending.
    let space = user.get(&format!("/spaces/{team}")).await;
    let token = user
        .create(
            "/me/tokens",
            json!({
                "name": "flush-tok",
                "spaceId": team,
                "membershipId": field(&space, "membershipId"),
            }),
        )
        .await;
    let bearer = Client::new(&hub).bearer(field(&token, "token"));
    let ticket2 = pending(&hub, &bearer, &target).await.unwrap();
    let (end0, mut peer0) = duplex(1024);
    let (end1, _peer1) = duplex(1024);
    let flush_entered = Arc::new(Notify::new());
    let blocked = BufferedEnd {
        inner: end1,
        buf: Vec::new(),
        block_flush: Some(flush_entered.clone()),
    };
    let (relay2, ends2) = activate_with_ends(
        ticket2,
        &hub.access,
        target.host_key.clone(),
        [Box::new(end0), Box::new(blocked)],
    )
    .await
    .unwrap();
    let run2 = tokio::spawn(run_gated_relay(relay2, ends2));
    peer0.write_all(b"wait").await.unwrap();
    timeout(DEADLINE, flush_entered.notified()).await.unwrap();
    let (result, _) = timeout(DEADLINE, async {
        user.delete(&format!("/me/tokens/{}", id(&token))).await;
        run2.await.unwrap()
    })
    .await
    .unwrap();
    assert!(result.is_ok());
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn full_channel_capacity_preserves_audit_attribution_and_auth_precedence() {
    let store = Installation::new();
    let (hub, _time) = store.timed();
    let visitor = Client::new(&hub);
    let admin = visitor.login("admin", &store.password).await;
    let actor = field(&admin.get("/me").await, "actorId").to_owned();
    let team = admin.team("Team").await;
    let target = object(&hub, &team).await;

    let mut held = Vec::new();
    for _ in 0..128 {
        held.push(pending(&hub, &admin, &target).await.unwrap());
    }
    // Unauthenticated caller still gets 401 instead of 503 capacity disclosure.
    assert!(matches!(
        pending(&hub, &visitor, &target).await,
        Err(crate::access::contract::UNAUTHENTICATED)
    ));
    let before: i64 = hub
        .access
        .call(false, |owner| {
            Ok(owner
                .db
                .query_one("SELECT max(sequence) FROM access_events", [], |r| r.get(0))?)
        })
        .await
        .unwrap();
    // Authenticated caller gets 503 BEFORE target lookup (no target oracle), preserving actor/credential/space attribution.
    assert!(matches!(
        pending(&hub, &admin, &target).await,
        Err(UNAVAILABLE)
    ));
    let row: (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        String,
    ) = hub
        .access
        .call(false, move |owner| {
            Ok(owner.db.query_one(
                "SELECT initiator, credential_kind, space_id, target_id, result, reason
                 FROM access_events WHERE sequence > ? AND action = 'pending'
                 ORDER BY sequence DESC LIMIT 1",
                [before],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        row,
        (
            actor,
            Some("session".to_owned()),
            Some(team),
            None,
            "denied".to_owned(),
            "unavailable".to_owned(),
        )
    );
    drop(held);
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn worker_error_shutdown_and_drop_explicitly_unlock_directory_with_cloned_fd() {
    for via_drop in [false, true] {
        let store = Installation::new();
        let dir = store.root.path().join("data");
        let opened = Store::open(&dir).unwrap();
        let retained_dup = opened.owner.try_clone().unwrap();
        let hub = Hub::start(opened, ORIGIN).unwrap();
        let admin = Client::new(&hub).login("admin", &store.password).await;
        hub.access
            .call(false, |owner| {
                owner.lose_commit_result = true;
                Ok(())
            })
            .await
            .unwrap();
        // Force a durable write with uncertain commit so the worker exits with Err.
        admin
            .call("POST", "/admin/spaces", json!({"name": "Lost"}), 503)
            .await;
        timeout(DEADLINE, hub.owner_lost()).await.unwrap();
        if via_drop {
            drop(hub);
        } else {
            assert!(hub.shutdown().await.is_err());
        }
        // Even while retained_dup still holds the open file description, explicit
        // unlock() must have released the flock so a fresh Store::open succeeds.
        let fresh = Store::open(&dir).unwrap();
        let _ = fresh.owner.unlock();
        drop(fresh);
        drop(retained_dup);
    }
}

#[tokio::test]
async fn same_iteration_revoke_and_activate_preserves_grant_id_on_open_denial() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let admin = visitor.login("admin", &store.password).await;
    let team = admin.team("Team").await;
    let invite = admin.invite(&team, "member", 1).await;
    let password = secret();
    visitor
        .create(
            "/invitations/accept",
            json!({"token": invite_code(&invite), "password": password}),
        )
        .await;
    let member = visitor.login("member", &password).await;
    let membership_id = field(
        &member.get(&format!("/spaces/{team}")).await,
        "membershipId",
    )
    .to_owned();
    let target = object(&hub, &team).await;
    let ticket = pending(&hub, &member, &target).await.unwrap();
    let attempt_id = ticket.attempt().to_owned();

    // Pause the worker so priority DELETE and ordinary activate arrive in the same iteration.
    let resume = pause(&hub).await;
    let (mut peer, hub_end) = tokio::io::duplex(64);
    let (hub_other, mut other_peer) = tokio::io::duplex(64);
    let remove_path = format!("/admin/spaces/{team}/members/{membership_id}");
    let delete_task = enqueue(admin.call("DELETE", &remove_path, Value::Null, 204));
    let activate_task = enqueue(activate_with_ends(
        ticket,
        &hub.access,
        target.host_key.clone(),
        [Box::new(hub_end), Box::new(hub_other)],
    ));
    resume.send(()).unwrap();

    timeout(DEADLINE, delete_task).await.unwrap();
    assert!(matches!(
        timeout(DEADLINE, activate_task).await.unwrap(),
        Err(NOT_FOUND)
    ));
    let mut buf = [0_u8; 8];
    assert_eq!(
        timeout(DEADLINE, peer.read(&mut buf))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(
        timeout(DEADLINE, other_peer.read(&mut buf))
            .await
            .unwrap()
            .unwrap(),
        0
    );

    let grant: Option<String> = hub
        .access
        .call(false, move |owner| {
            Ok(owner.db.query_one(
                "SELECT grant_id FROM access_events WHERE action='open' AND result='denied' AND attempt_id=?1",
                [&attempt_id],
                |row| row.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(grant.as_deref(), Some(membership_id.as_str()));
    hub.shutdown().await.unwrap();

    // A Pending ticket from installation A must not write foreign identifiers into installation B's audit log.
    let store_a = Installation::new();
    let store_b = Installation::new();
    let hub_a = store_a.start();
    let hub_b = store_b.start();
    let admin_a = Client::new(&hub_a).login("admin", &store_a.password).await;
    let team_a = admin_a.team("TeamA").await;
    let target_a = object(&hub_a, &team_a).await;
    let foreign_ticket = pending(&hub_a, &admin_a, &target_a).await.unwrap();
    let foreign_attempt = foreign_ticket.attempt().to_owned();
    hub_a.shutdown().await.unwrap();
    refused(&hub_b, foreign_ticket, &target_a, NOT_FOUND).await;
    let leaked: i64 = hub_b
        .access
        .call(false, move |owner| {
            Ok(owner.db.query_one(
                "SELECT count(*) FROM access_events WHERE attempt_id=?1",
                [&foreign_attempt],
                |row| row.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(leaked, 0);
    hub_b.shutdown().await.unwrap();
}

#[tokio::test]
async fn admit_by_binding_denial_matrix_and_file_kind_capacity() {
    let store = Installation::new();
    let hub = store.start();
    let (admin, member, team) = enrolled(&hub, &store.password).await;
    let other = admin.team("OtherOnlyAdmin").await;
    let team_view = member.get(&format!("/spaces/{team}")).await;
    let member_m1 = field(&team_view, "membershipId").to_owned();

    let mut target = object(&hub, &team).await;
    let foreign_target = object(&hub, &other).await;
    let initial_binding = target.binding_id.clone();

    let req_evidence = |client: &Client, membership_id: Option<String>| Evidence::Request {
        credentials: client.credentials(),
        membership_id,
    };

    // 1. Unknown bindingId -> NOT_FOUND.
    assert!(matches!(
        hub.access
            .pending_by_binding(
                req_evidence(&member, Some(member_m1.clone())),
                security::id(),
                ChannelKind::Stream,
            )
            .await,
        Err(NOT_FOUND)
    ));

    // 2. Foreign space binding (member is not in `other`) -> NOT_FOUND.
    assert!(matches!(
        hub.access
            .pending_by_binding(
                req_evidence(&member, Some(member_m1.clone())),
                foreign_target.binding_id.clone(),
                ChannelKind::Stream,
            )
            .await,
        Err(NOT_FOUND)
    ));

    // 3. Session with mismatched membershipId -> NOT_FOUND.
    assert!(matches!(
        hub.access
            .pending_by_binding(
                req_evidence(&member, Some(security::id())),
                initial_binding.clone(),
                ChannelKind::Stream,
            )
            .await,
        Err(NOT_FOUND)
    ));

    // 4. Retired binding after bump_target -> NOT_FOUND; new binding succeeds.
    bump_target(&hub, &mut target).await;
    assert!(matches!(
        hub.access
            .pending_by_binding(
                req_evidence(&member, Some(member_m1.clone())),
                initial_binding,
                ChannelKind::Stream,
            )
            .await,
        Err(NOT_FOUND)
    ));

    // 5. File-kind capacity cap (8) is enforced independently from Stream slots.
    let mut held_files = Vec::new();
    for _ in 0..8 {
        held_files.push(
            hub.access
                .pending_by_binding(
                    req_evidence(&member, Some(member_m1.clone())),
                    target.binding_id.clone(),
                    ChannelKind::File,
                )
                .await
                .unwrap(),
        );
    }
    assert!(matches!(
        hub.access
            .pending_by_binding(
                req_evidence(&member, Some(member_m1.clone())),
                target.binding_id.clone(),
                ChannelKind::File,
            )
            .await,
        Err(UNAVAILABLE)
    ));
    // A Stream channel still fits in the remaining 120 overall channel slots.
    let stream_ticket = hub
        .access
        .pending_by_binding(
            req_evidence(&member, Some(member_m1.clone())),
            target.binding_id.clone(),
            ChannelKind::Stream,
        )
        .await
        .unwrap();
    drop(stream_ticket);
    drop(held_files);

    // 6. Stopped target's bindingId -> NOT_FOUND.
    let stopped_binding = target.binding_id.clone();
    hub.set_target(team.clone(), target.id.clone(), TargetInput::Stopped)
        .await
        .unwrap();
    assert!(matches!(
        hub.access
            .pending_by_binding(
                req_evidence(&member, Some(member_m1)),
                stopped_binding,
                ChannelKind::Stream,
            )
            .await,
        Err(NOT_FOUND)
    ));

    hub.shutdown().await.unwrap();
    let dir = store.root.path().join("data");
    let (ok, report) = Store::inspect(&dir).unwrap();
    assert!(ok, "Store::inspect failed:\n{report}");
}

#[tokio::test]
async fn directory_lock_stays_held_by_slot_holder_after_hub_shutdown_and_drop() {
    for via_drop in [false, true] {
        let store = Installation::new();
        let dir = store.root.path().join("data");
        let hub = store.start();
        let admin = Client::new(&hub).login("admin", &store.password).await;
        let team = admin.team("LockTeam").await;
        let target = object(&hub, &team).await;

        let ticket = pending(&hub, &admin, &target).await.unwrap();
        let held_slot = ticket.holder().clone();
        drop(ticket);

        if via_drop {
            drop(hub);
        } else {
            hub.shutdown().await.unwrap();
        }

        let err = Store::open(&dir).err().expect("lock must stay held");
        assert!(
            err.to_string().contains("already in use"),
            "unexpected error while SlotHolder is alive: {err}"
        );

        drop(held_slot);
        let reopened = Store::open(&dir).unwrap();
        drop(reopened);
        let (ok, report) = Store::inspect(&dir).unwrap();
        assert!(ok, "Store::inspect failed:\n{report}");
    }
}
