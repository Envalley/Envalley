//! Standalone `#[ignore]` stand runner for autonomous Docker and Nginx
//! environment-file verification (see `docs/verification.md#environment-files`).
//! Excluded from the shipped `dist/envalley-hub` binary. Opens an operator-initialized
//! Hub store, binds a real TCP listener on a `current_thread` runtime, and applies
//! target definitions from an operator-managed JSON file on startup and updates.

use std::{
    collections::{BTreeMap, HashSet},
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use app_hub::{
    Hub, TargetControl, router, serve,
    store::Store,
    targets::{FilePolicy, RunningGuest, TargetInput},
};
use russh::keys::{PrivateKey, PublicKey};
use serde::Deserialize;
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    sync::oneshot,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StandTargets {
    targets: Vec<StandTargetEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StandTargetEntry {
    space_id: String,
    environment_id: String,
    state: String,
    #[serde(default)]
    generation: Option<u64>,
    #[serde(default)]
    instance_id: Option<String>,
    #[serde(default)]
    start_marker: Option<String>,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    os_user: Option<String>,
    #[serde(default)]
    host_key_path: Option<String>,
    #[serde(default)]
    service_key_path: Option<String>,
    #[serde(default)]
    files: Option<StandFilePolicy>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StandFilePolicy {
    uid: u32,
    roots: BTreeMap<String, String>,
}

fn build_target_input(entry: StandTargetEntry) -> Result<(String, String, TargetInput)> {
    let input = match entry.state.as_str() {
        "stopped" => TargetInput::Stopped,
        "unverified" => TargetInput::Unverified,
        "running" => {
            let host_key_raw = fs::read_to_string(
                entry
                    .host_key_path
                    .as_deref()
                    .ok_or_else(|| anyhow!("missing hostKeyPath"))?,
            )?;
            let host_key = PublicKey::from_openssh(host_key_raw.trim())
                .context("parsing guest host public key")?;
            let service_key_raw = fs::read_to_string(
                entry
                    .service_key_path
                    .as_deref()
                    .ok_or_else(|| anyhow!("missing serviceKeyPath"))?,
            )?;
            let service_key = Arc::new(
                PrivateKey::from_openssh(service_key_raw.trim())
                    .context("parsing service private key")?,
            );
            let address: SocketAddr = entry
                .address
                .as_deref()
                .ok_or_else(|| anyhow!("missing address"))?
                .parse()
                .context("parsing guest SSH address")?;
            let files = entry.files.map(|f| FilePolicy {
                uid: f.uid,
                roots: f.roots,
            });
            TargetInput::Running(Box::new(RunningGuest {
                generation: entry.generation.unwrap_or(1),
                instance_id: entry
                    .instance_id
                    .ok_or_else(|| anyhow!("missing instanceId"))?,
                start_marker: entry.start_marker,
                address,
                os_user: entry.os_user.unwrap_or_else(|| "dev".to_owned()),
                guest_host_key: host_key,
                service_key,
                files,
            }))
        }
        other => return Err(anyhow!("unknown target state: {other}")),
    };
    Ok((entry.space_id, entry.environment_id, input))
}

async fn apply_targets_raw(
    targets: &TargetControl,
    raw: &str,
    known_envs: &mut HashSet<String>,
    fail_on_reject: bool,
) -> Result<()> {
    let spec: StandTargets = serde_json::from_str(raw).context("parsing stand targets JSON")?;
    let mut parsed = Vec::with_capacity(spec.targets.len());
    for entry in spec.targets {
        parsed.push(build_target_input(entry)?);
    }
    let mut seen = HashSet::new();
    for (space_id, env_id, input) in parsed {
        seen.insert(env_id.clone());
        if let Err(err) = targets.set(space_id, env_id.clone(), input).await {
            if fail_on_reject {
                return Err(anyhow!("initial target {env_id} rejected: {err}"));
            }
            eprintln!("file-stand: set_target({env_id}) rejected: {err}");
        }
    }
    for old in known_envs.difference(&seen) {
        let _ = targets.remove(old.clone()).await;
    }
    *known_envs = seen;
    Ok(())
}

async fn apply_targets(
    targets: &TargetControl,
    path: &Path,
    known_envs: &mut HashSet<String>,
    fail_on_reject: bool,
) -> Result<String> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading targets file {}", path.display()))?;
    apply_targets_raw(targets, &raw, known_envs, fail_on_reject).await?;
    Ok(raw)
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "autonomous Docker and Nginx stand runner invoked explicitly during environment-file verification"]
async fn run_file_stand() -> Result<()> {
    let data_dir = PathBuf::from(
        env::var("ENVALLEY_STAND_DATA_DIR").context("ENVALLEY_STAND_DATA_DIR must be set")?,
    );
    let bind_addr =
        env::var("ENVALLEY_STAND_BIND").unwrap_or_else(|_| "127.0.0.1:18080".to_owned());
    let public_origin = env::var("ENVALLEY_STAND_PUBLIC_ORIGIN")
        .context("ENVALLEY_STAND_PUBLIC_ORIGIN must be set")?;
    let targets_path = PathBuf::from(
        env::var("ENVALLEY_STAND_TARGETS_FILE")
            .context("ENVALLEY_STAND_TARGETS_FILE must be set")?,
    );
    let ready_file = env::var("ENVALLEY_STAND_READY_FILE")
        .ok()
        .map(PathBuf::from);

    let store = Store::open(&data_dir).context("opening initialized Hub store")?;
    let hub = Hub::start(store, &public_origin).context("starting Hub")?;
    let targets = hub.targets();
    let mut known_envs = HashSet::new();
    let initial_raw = apply_targets(&targets, &targets_path, &mut known_envs, true).await?;

    let listener = TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("binding {bind_addr}"))?;
    let actual_addr = listener.local_addr()?;
    let routes = router(&hub);

    // Watch the targets file for updates (and SIGHUP) in a lightweight background task.
    let watcher_targets = targets.clone();
    let watcher_path = targets_path.clone();
    let (watch_stop_tx, mut watch_stop_rx) = oneshot::channel::<()>();
    let watcher = tokio::spawn(async move {
        let mut last_raw = initial_raw;
        let mut hup = signal(SignalKind::hangup()).ok();
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                biased;
                _ = &mut watch_stop_rx => break,
                _ = async {
                    if let Some(sig) = hup.as_mut() {
                        sig.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    match apply_targets(&watcher_targets, &watcher_path, &mut known_envs, false).await {
                        Ok(raw) => last_raw = raw,
                        Err(err) => eprintln!("file-stand: reload on SIGHUP failed: {err}"),
                    }
                }
                _ = tick.tick() => {
                    match fs::read_to_string(&watcher_path) {
                        Ok(raw) if raw != last_raw => {
                            match apply_targets_raw(&watcher_targets, &raw, &mut known_envs, false).await {
                                Ok(()) => last_raw = raw,
                                Err(err) => eprintln!("file-stand: reload failed (will retry): {err}"),
                            }
                        }
                        Ok(_) => {}
                        Err(err) => eprintln!("file-stand: reading targets file failed: {err}"),
                    }
                }
            }
        }
    });

    let mut term = signal(SignalKind::terminate())?;
    let mut intr = signal(SignalKind::interrupt())?;
    let stop = async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = intr.recv() => {}
        }
    };

    let res = serve(listener, routes, hub, stop, move || {
        if let Some(path) = ready_file {
            fs::write(path, format!("{actual_addr}\n"))?;
        }
        println!("file-stand ready on {actual_addr}");
        Ok(())
    })
    .await;
    let _ = watch_stop_tx.send(());
    let _ = watcher.await;
    res
}

#[test]
fn stand_targets_schema_parses_valid_entries_and_rejects_unknown_fields_or_states() {
    use russh::keys::{PrivateKey, ssh_key::private::Ed25519Keypair};

    let valid_stopped = r#"{"targets":[{"spaceId":"00000000000000000000000000000001","environmentId":"00000000000000000000000000000002","state":"stopped"}]}"#;
    let spec: StandTargets = serde_json::from_str(valid_stopped).unwrap();
    let (_, _, input) = build_target_input(spec.targets.into_iter().next().unwrap()).unwrap();
    assert!(matches!(input, TargetInput::Stopped));

    let valid_unverified = r#"{"targets":[{"spaceId":"00000000000000000000000000000001","environmentId":"00000000000000000000000000000002","state":"unverified"}]}"#;
    let spec: StandTargets = serde_json::from_str(valid_unverified).unwrap();
    let (_, _, input) = build_target_input(spec.targets.into_iter().next().unwrap()).unwrap();
    assert!(matches!(input, TargetInput::Unverified));

    // Valid running entry parses with real Ed25519 host/service key files.
    let tmp = tempfile::tempdir().unwrap();
    let mut seed1 = [0u8; 32];
    let mut seed2 = [0u8; 32];
    getrandom::fill(&mut seed1).unwrap();
    getrandom::fill(&mut seed2).unwrap();
    let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&seed1));
    let svc_key = PrivateKey::from(Ed25519Keypair::from_seed(&seed2));
    let host_path = tmp.path().join("host.pub");
    let svc_path = tmp.path().join("svc.key");
    fs::write(&host_path, host_key.public_key().to_openssh().unwrap()).unwrap();
    fs::write(
        &svc_path,
        svc_key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap()
            .as_str(),
    )
    .unwrap();
    let valid_running = serde_json::json!({
        "targets": [{
            "spaceId": "00000000000000000000000000000001",
            "environmentId": "00000000000000000000000000000002",
            "state": "running",
            "generation": 1,
            "instanceId": "00000000000000000000000000000003",
            "startMarker": "boot-1",
            "address": "127.0.0.1:2222",
            "osUser": "dev",
            "hostKeyPath": host_path,
            "serviceKeyPath": svc_path,
            "files": {"uid": 1000, "roots": {"work": "/home/dev"}}
        }]
    })
    .to_string();
    let spec: StandTargets = serde_json::from_str(&valid_running).unwrap();
    let (_, _, input) = build_target_input(spec.targets.into_iter().next().unwrap()).unwrap();
    assert!(matches!(input, TargetInput::Running(_)));

    // Missing required running fields (hostKeyPath / serviceKeyPath / address / instanceId) fail.
    for missing in ["hostKeyPath", "serviceKeyPath", "address", "instanceId"] {
        let mut val: serde_json::Value = serde_json::from_str(&valid_running).unwrap();
        val["targets"][0].as_object_mut().unwrap().remove(missing);
        let spec: StandTargets = serde_json::from_value(val).unwrap();
        assert!(
            build_target_input(spec.targets.into_iter().next().unwrap()).is_err(),
            "missing {missing} must fail"
        );
    }

    // Unknown field is rejected by deny_unknown_fields.
    let extra = r#"{"targets":[{"spaceId":"00000000000000000000000000000001","environmentId":"00000000000000000000000000000002","state":"stopped","extra":true}]}"#;
    assert!(serde_json::from_str::<StandTargets>(extra).is_err());

    // Unknown state fails build_target_input.
    let bad_state = r#"{"targets":[{"spaceId":"00000000000000000000000000000001","environmentId":"00000000000000000000000000000002","state":"bogus"}]}"#;
    let spec: StandTargets = serde_json::from_str(bad_state).unwrap();
    assert!(build_target_input(spec.targets.into_iter().next().unwrap()).is_err());
}
