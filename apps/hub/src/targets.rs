//! Authoritative in-memory guest targets owned by the access worker.
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    net::SocketAddr,
    sync::Arc,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey};

use crate::{access::channels::Registry, security};

const MAX_GENERATION: u64 = 9_007_199_254_740_991;
const MAX_PATH_BYTES: usize = 4095;
pub(crate) const MAX_SEGMENT_BYTES: usize = 255;
const MAX_ROOTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetError {
    /// Input failed validation; no target state was mutated.
    Invalid(String),
    /// Host key replay, marker conflict/rollback/downgrade, or instance aliasing
    /// violated run identity; affected environments were retired and demoted to `Unverified`.
    WitnessViolation,
    /// Access worker is stopping or unavailable; no target state was mutated.
    Stopping,
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(msg) => f.write_str(msg),
            Self::WitnessViolation => {
                f.write_str("Guest restart violated SSH host key or start marker witness")
            }
            Self::Stopping => f.write_str("Hub is stopping"),
        }
    }
}

impl std::error::Error for TargetError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilePolicy {
    pub uid: u32,
    pub roots: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct RunningGuest {
    pub instance_id: String,
    pub generation: u64,
    pub address: SocketAddr,
    pub os_user: String,
    pub guest_host_key: PublicKey,
    pub service_key: Arc<PrivateKey>,
    pub files: Option<FilePolicy>,
    /// Independent start witness (e.g. provider container start marker).
    /// Reusing any retired host key, changing `start_marker` while reusing a host
    /// key, swapping the host key under the same marker, dropping a previously seen
    /// marker, or rolling back to a superseded/stopped marker is rejected.
    pub start_marker: Option<String>,
}

#[derive(Clone, Debug)]
pub enum TargetInput {
    Running(Box<RunningGuest>),
    Stopped,
    Unverified,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BindingKey {
    pub space_id: String,
    pub environment_id: String,
    pub binding_id: String,
}

#[derive(Clone)]
pub(crate) struct PreparedTarget {
    pub environment_id: String,
    pub space_id: String,
    pub binding_id: String,
    pub guest_run_id: String,
    pub guest: RunningGuest,
}

impl PreparedTarget {
    fn key(&self) -> BindingKey {
        BindingKey {
            space_id: self.space_id.clone(),
            environment_id: self.environment_id.clone(),
            binding_id: self.binding_id.clone(),
        }
    }

    fn same_version(&self, space_id: &str, other: &RunningGuest) -> bool {
        self.space_id == space_id
            && self.guest.instance_id == other.instance_id
            && self.guest.generation == other.generation
            && self.guest.address == other.address
            && self.guest.os_user == other.os_user
            && self.guest.guest_host_key.key_data() == other.guest_host_key.key_data()
            && self.guest.service_key.public_key().key_data()
                == other.service_key.public_key().key_data()
            && self.guest.files == other.files
    }
}

#[derive(Clone)]
pub(crate) enum TargetState {
    Prepared(Arc<PreparedTarget>),
    Stopped,
    /// `Some(instance_id)` retains ownership of a transient observation-loss
    /// witness so the same environment can recover, aliasing is still caught,
    /// and a subsequent `Stopped`/`remove()`/rebuild retires the witness.
    /// `None` is used for initial `Unverified` or post-violation demotion.
    Unverified(Option<String>),
}

#[derive(Clone)]
pub(crate) struct TargetRecord {
    pub environment_id: String,
    pub space_id: String,
    pub state: TargetState,
}

#[derive(Default)]
struct InstanceWitness {
    /// Host key blob -> `start_marker` observed when this key first appeared.
    seen_host_keys: HashMap<Vec<u8>, Option<String>>,
    /// Currently active `(owner_env_id, start_marker, host_key_blob)`, if any.
    active: Option<(String, Option<String>, Vec<u8>)>,
    /// Host key blobs retired by rotation, stop, removal, rebuild, or violation.
    retired_keys: HashSet<Vec<u8>>,
    /// Superseded, stopped, or rejected `start_marker`s that cannot be resurrected.
    retired_markers: HashSet<String>,
    /// Whether any `Some(marker)` has ever been observed for this instance.
    had_marker: bool,
}

#[derive(Default)]
pub(crate) struct TargetDirectory {
    records: HashMap<String, TargetRecord>,
    #[cfg(test)]
    by_binding: HashMap<String, String>,
    witnesses: HashMap<String, InstanceWitness>,
}

impl TargetDirectory {
    pub(crate) fn get(&self, environment_id: &str) -> Option<&TargetRecord> {
        self.records.get(environment_id)
    }

    #[cfg(test)]
    pub(crate) fn by_binding(&self, binding_id: &str) -> Option<&Arc<PreparedTarget>> {
        let env_id = self.by_binding.get(binding_id)?;
        match &self.records.get(env_id)?.state {
            TargetState::Prepared(prepared) if prepared.binding_id == binding_id => Some(prepared),
            _ => None,
        }
    }

    pub(crate) fn publish(
        &mut self,
        space_id: String,
        environment_id: String,
        input: TargetInput,
        channels: &Registry,
    ) -> std::result::Result<Option<String>, TargetError> {
        if !security::valid_id(&space_id) {
            return Err(TargetError::Invalid("Invalid spaceId".into()));
        }
        if !security::valid_id(&environment_id) {
            return Err(TargetError::Invalid("Invalid environmentId".into()));
        }

        match input {
            TargetInput::Running(mut guest) => {
                let guest_run_id = validate_running(&mut guest)?;
                let host_blob = guest.guest_host_key.to_bytes().map_err(|err| {
                    TargetError::Invalid(format!("Invalid guest host key: {err}"))
                })?;

                let aliased_env = self
                    .witnesses
                    .get(&guest.instance_id)
                    .and_then(|w| w.active.as_ref())
                    .map(|(owner_env, ..)| owner_env)
                    .filter(|owner_env| owner_env.as_str() != environment_id)
                    .cloned();

                if aliased_env.is_some()
                    || self.violates_start_witness(
                        &guest.instance_id,
                        &host_blob,
                        guest.start_marker.as_deref(),
                    )
                {
                    // Reject host-key replay, same-marker key swap, marker downgrade,
                    // rollback to a superseded/stopped marker, or cross-environment
                    // instance aliasing: retire active bindings AND witness history
                    // (including any prior instance owned by either environment) so
                    // stale publishes cannot resurrect Unverified.
                    self.retire_witness_on_violation(
                        &guest.instance_id,
                        &host_blob,
                        guest.start_marker.as_deref(),
                    );
                    if let Some(other_env) = aliased_env {
                        let other_space = self.records.get(&other_env).map(|r| r.space_id.clone());
                        if let Some(other_inst) = self.retire_existing(&other_env, channels) {
                            self.retire_active_witness(&other_inst);
                        }
                        if let Some(other_space) = other_space {
                            self.records.insert(
                                other_env.clone(),
                                TargetRecord {
                                    environment_id: other_env,
                                    space_id: other_space,
                                    state: TargetState::Unverified(None),
                                },
                            );
                        }
                    }
                    if let Some(old_inst) = self.retire_existing(&environment_id, channels) {
                        self.retire_active_witness(&old_inst);
                    }
                    self.records.insert(
                        environment_id.clone(),
                        TargetRecord {
                            environment_id,
                            space_id,
                            state: TargetState::Unverified(None),
                        },
                    );
                    return Err(TargetError::WitnessViolation);
                }

                if let Some(existing) = self.records.get(&environment_id)
                    && let TargetState::Prepared(prepared) = &existing.state
                    && prepared.same_version(&space_id, &guest)
                {
                    return Ok(Some(prepared.binding_id.clone()));
                }

                if let Some(old_inst) = self.retire_existing(&environment_id, channels)
                    && old_inst != guest.instance_id
                {
                    self.retire_active_witness(&old_inst);
                }

                let binding_id = security::id();
                self.record_start_witness(
                    &guest.instance_id,
                    &environment_id,
                    host_blob,
                    guest.start_marker.clone(),
                );
                let prepared = Arc::new(PreparedTarget {
                    environment_id: environment_id.clone(),
                    space_id: space_id.clone(),
                    binding_id: binding_id.clone(),
                    guest_run_id,
                    guest: *guest,
                });
                #[cfg(test)]
                self.by_binding
                    .insert(binding_id.clone(), environment_id.clone());
                self.records.insert(
                    environment_id.clone(),
                    TargetRecord {
                        environment_id,
                        space_id,
                        state: TargetState::Prepared(prepared),
                    },
                );
                Ok(Some(binding_id))
            }
            TargetInput::Stopped => {
                if let Some(instance_id) = self.retire_existing(&environment_id, channels) {
                    self.retire_active_witness(&instance_id);
                }
                self.records.insert(
                    environment_id.clone(),
                    TargetRecord {
                        environment_id,
                        space_id,
                        state: TargetState::Stopped,
                    },
                );
                Ok(None)
            }
            TargetInput::Unverified => {
                // Keep witness.active intact on transient observation loss and retain
                // `last_instance` so the same environment can recover while aliasing
                // and subsequent Stopped/remove()/rebuild still retire the witness.
                let last_instance = self.retire_existing(&environment_id, channels);
                self.records.insert(
                    environment_id.clone(),
                    TargetRecord {
                        environment_id,
                        space_id,
                        state: TargetState::Unverified(last_instance),
                    },
                );
                Ok(None)
            }
        }
    }

    pub(crate) fn remove(&mut self, environment_id: &str, channels: &Registry) {
        if let Some(instance_id) = self.retire_existing(environment_id, channels) {
            self.retire_active_witness(&instance_id);
        }
        self.records.remove(environment_id);
    }

    fn violates_start_witness(
        &self,
        instance_id: &str,
        host_blob: &[u8],
        start_marker: Option<&str>,
    ) -> bool {
        let Some(witness) = self.witnesses.get(instance_id) else {
            return false;
        };
        let retired_key = witness.retired_keys.contains(host_blob);
        let reused_key_across_marker = witness
            .seen_host_keys
            .get(host_blob)
            .is_some_and(|prev| prev.as_deref() != start_marker);
        let dropped_marker = start_marker.is_none() && witness.had_marker;
        let rolled_back_marker = start_marker.is_some_and(|m| witness.retired_markers.contains(m));
        let conflicting_marker_key = start_marker.is_some()
            && witness
                .active
                .as_ref()
                .is_some_and(|(_, active_marker, active_blob)| {
                    active_marker.as_deref() == start_marker && active_blob.as_slice() != host_blob
                });
        retired_key
            || reused_key_across_marker
            || dropped_marker
            || rolled_back_marker
            || conflicting_marker_key
    }

    fn retire_active_witness(&mut self, instance_id: &str) {
        if let Some(witness) = self.witnesses.get_mut(instance_id)
            && let Some((_, prev_marker, prev_key)) = witness.active.take()
        {
            witness.retired_keys.insert(prev_key);
            if let Some(marker) = prev_marker {
                witness.retired_markers.insert(marker);
            }
        }
    }

    fn retire_witness_on_violation(
        &mut self,
        instance_id: &str,
        rejected_key: &[u8],
        rejected_marker: Option<&str>,
    ) {
        let witness = self.witnesses.entry(instance_id.to_owned()).or_default();
        if let Some((_, prev_marker, prev_key)) = witness.active.take() {
            witness.retired_keys.insert(prev_key);
            if let Some(marker) = prev_marker {
                witness.retired_markers.insert(marker);
            }
        }
        witness.retired_keys.insert(rejected_key.to_vec());
        if let Some(marker) = rejected_marker {
            witness.had_marker = true;
            witness.retired_markers.insert(marker.to_owned());
        }
    }

    fn record_start_witness(
        &mut self,
        instance_id: &str,
        owner_env_id: &str,
        host_blob: Vec<u8>,
        marker: Option<String>,
    ) {
        let witness = self.witnesses.entry(instance_id.to_owned()).or_default();
        if let Some((_, prev_marker, prev_key)) = &witness.active {
            if prev_key != &host_blob {
                witness.retired_keys.insert(prev_key.clone());
            }
            if prev_marker != &marker
                && let Some(prev) = prev_marker
            {
                witness.retired_markers.insert(prev.clone());
            }
        }
        if marker.is_some() {
            witness.had_marker = true;
        }
        witness.active = Some((owner_env_id.to_owned(), marker.clone(), host_blob.clone()));
        witness.seen_host_keys.entry(host_blob).or_insert(marker);
    }

    fn retire_existing(&mut self, environment_id: &str, channels: &Registry) -> Option<String> {
        match &self.records.get(environment_id)?.state {
            TargetState::Prepared(prepared) => {
                channels.retire(&prepared.key());
                #[cfg(test)]
                self.by_binding.remove(&prepared.binding_id);
                Some(prepared.guest.instance_id.clone())
            }
            TargetState::Unverified(last_instance) => last_instance.clone(),
            TargetState::Stopped => None,
        }
    }
}

pub(crate) fn guest_run_id_for(key: &PublicKey) -> std::result::Result<String, TargetError> {
    if key.algorithm() != Algorithm::Ed25519 {
        return Err(TargetError::Invalid(
            "Guest host key must be ssh-ed25519".into(),
        ));
    }
    Ok(key.fingerprint(HashAlg::Sha256).to_string())
}

fn valid_os_user(value: &str) -> bool {
    let mut bytes = value.bytes();
    value != "root"
        && (1..=32).contains(&value.len())
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

pub(crate) fn valid_root_id(value: &str) -> bool {
    let mut bytes = value.bytes();
    (1..=63).contains(&value.len())
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

fn valid_root_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    if rest.is_empty() || path.len() > MAX_PATH_BYTES || path.contains('\0') {
        return false;
    }
    rest.split('/').all(|segment| {
        !segment.is_empty()
            && segment.len() <= MAX_SEGMENT_BYTES
            && segment != "."
            && segment != ".."
    })
}

pub(crate) fn valid_generation(generation: u64) -> bool {
    (1..=MAX_GENERATION).contains(&generation)
}

pub(crate) fn valid_guest_run_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b':' | b'+' | b'/' | b'_' | b'.' | b'-')
        })
}

pub(crate) fn valid_path_b64(encoded: &str, allow_empty: bool) -> bool {
    if encoded.is_empty() {
        return allow_empty;
    }
    if encoded.len() > 5460 {
        return false;
    }
    let mut decoded_buf = [0u8; MAX_PATH_BYTES + 4];
    let Ok(decoded_len) = URL_SAFE_NO_PAD.decode_slice(encoded.as_bytes(), &mut decoded_buf) else {
        return false;
    };
    let decoded = &decoded_buf[..decoded_len];
    if decoded.is_empty() || decoded.len() > MAX_PATH_BYTES {
        return false;
    }
    let mut reencoded = [0u8; 5464];
    let Ok(reencoded_len) = URL_SAFE_NO_PAD.encode_slice(decoded, &mut reencoded) else {
        return false;
    };
    if &reencoded[..reencoded_len] != encoded.as_bytes() {
        return false;
    }
    decoded.split(|&b| b == b'/').all(|segment| {
        !segment.is_empty()
            && segment.len() <= MAX_SEGMENT_BYTES
            && segment != b"."
            && segment != b".."
            && !segment.contains(&0)
    })
}

fn validate_running(guest: &mut RunningGuest) -> std::result::Result<String, TargetError> {
    if !security::valid_id(&guest.instance_id) {
        return Err(TargetError::Invalid("Invalid instanceId".into()));
    }
    if !valid_generation(guest.generation) {
        return Err(TargetError::Invalid("Invalid generation".into()));
    }
    if guest.address.port() == 0 {
        return Err(TargetError::Invalid("Invalid guest port".into()));
    }
    if !valid_os_user(&guest.os_user) {
        return Err(TargetError::Invalid("Invalid OS user".into()));
    }
    guest.guest_host_key.set_comment("");
    let guest_run_id = guest_run_id_for(&guest.guest_host_key)?;
    if !valid_guest_run_id(&guest_run_id) {
        return Err(TargetError::Invalid("Invalid guestRunId".into()));
    }
    if guest.service_key.algorithm() != Algorithm::Ed25519 {
        return Err(TargetError::Invalid(
            "Service key must be ssh-ed25519".into(),
        ));
    }
    if let Some(marker) = &guest.start_marker
        && (marker.is_empty() || marker.len() > 256)
    {
        return Err(TargetError::Invalid("Invalid startMarker".into()));
    }
    if let Some(files) = &guest.files {
        if files.uid == 0 {
            return Err(TargetError::Invalid(
                "Guest file UID must be non-root".into(),
            ));
        }
        if files.roots.is_empty() || files.roots.len() > MAX_ROOTS {
            return Err(TargetError::Invalid("Invalid guest file root count".into()));
        }
        for (root_id, path) in &files.roots {
            if !valid_root_id(root_id) {
                return Err(TargetError::Invalid("Invalid rootId".into()));
            }
            if !valid_root_path(path) {
                return Err(TargetError::Invalid("Invalid root path".into()));
            }
        }
    }
    Ok(guest_run_id)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use russh::keys::ssh_key::private::Ed25519Keypair;

    use super::*;

    fn gen_key() -> PrivateKey {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        PrivateKey::from(Ed25519Keypair::from_seed(&seed))
    }

    fn make_guest(
        instance_id: &str,
        host_key: &PublicKey,
        service_key: &Arc<PrivateKey>,
        start_marker: Option<&str>,
    ) -> RunningGuest {
        let mut roots = BTreeMap::new();
        roots.insert("work".to_owned(), "/home/dev".to_owned());
        RunningGuest {
            instance_id: instance_id.to_owned(),
            generation: 1,
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2222),
            os_user: "dev".to_owned(),
            guest_host_key: host_key.clone(),
            service_key: service_key.clone(),
            files: Some(FilePolicy { uid: 1000, roots }),
            start_marker: start_marker.map(str::to_owned),
        }
    }

    #[test]
    fn target_directory_enforces_host_key_witness_stopped_retirement_and_instance_uniqueness() {
        let mut dir = TargetDirectory::default();
        let channels = Registry::default();
        let space = security::id();
        let env = security::id();
        let inst = security::id();
        let key_a = gen_key().public_key().clone();
        let key_b = gen_key().public_key().clone();
        let svc = Arc::new(gen_key());

        // Publish key A with start marker 1.
        let b1 = dir
            .publish(
                space.clone(),
                env.clone(),
                TargetInput::Running(Box::new(make_guest(&inst, &key_a, &svc, Some("m1")))),
                &channels,
            )
            .unwrap()
            .unwrap();
        // Same version re-publish is idempotent and keeps the same bindingId.
        let b1_same = dir
            .publish(
                space.clone(),
                env.clone(),
                TargetInput::Running(Box::new(make_guest(&inst, &key_a, &svc, Some("m1")))),
                &channels,
            )
            .unwrap()
            .unwrap();
        assert_eq!(b1, b1_same);

        // Transient Unverified keeps witness active so the same (m1, key_a) recovers with a new bindingId.
        dir.publish(
            space.clone(),
            env.clone(),
            TargetInput::Unverified,
            &channels,
        )
        .unwrap();
        let b1_rec = dir
            .publish(
                space.clone(),
                env.clone(),
                TargetInput::Running(Box::new(make_guest(&inst, &key_a, &svc, Some("m1")))),
                &channels,
            )
            .unwrap()
            .unwrap();
        assert_ne!(b1, b1_rec);

        // Publish key B with start marker 2 -> new bindingId.
        let b2 = dir
            .publish(
                space.clone(),
                env.clone(),
                TargetInput::Running(Box::new(make_guest(&inst, &key_b, &svc, Some("m2")))),
                &channels,
            )
            .unwrap()
            .unwrap();
        assert_ne!(b1_rec, b2);
        assert!(dir.by_binding(&b1_rec).is_none());
        assert!(dir.by_binding(&b2).is_some());

        // Non-consecutive replay A -> B -> A with new marker 3 MUST fail with WitnessViolation!
        assert_eq!(
            dir.publish(
                space.clone(),
                env.clone(),
                TargetInput::Running(Box::new(make_guest(&inst, &key_a, &svc, Some("m3")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );
        assert!(matches!(
            dir.get(&env).unwrap().state,
            TargetState::Unverified(_)
        ));
        assert!(dir.by_binding(&b2).is_none());

        // Rejected fresh marker m3 MUST stay retired even when paired with a brand-new host key!
        let key_m3_fresh = gen_key().public_key().clone();
        assert_eq!(
            dir.publish(
                space.clone(),
                env.clone(),
                TargetInput::Running(Box::new(make_guest(&inst, &key_m3_fresh, &svc, Some("m3")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );

        // Out-of-order stale rollback to earlier pair (m1, key_A) after (m4, key_C) MUST fail!
        let key_c = gen_key().public_key().clone();
        let b3 = dir
            .publish(
                space.clone(),
                env.clone(),
                TargetInput::Running(Box::new(make_guest(&inst, &key_c, &svc, Some("m4")))),
                &channels,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            dir.publish(
                space.clone(),
                env.clone(),
                TargetInput::Running(Box::new(make_guest(&inst, &key_a, &svc, Some("m1")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );
        assert!(dir.by_binding(&b3).is_none());

        // Post-replay resurrection of (m4, key_C) after demotion MUST also be rejected!
        assert_eq!(
            dir.publish(
                space.clone(),
                env.clone(),
                TargetInput::Running(Box::new(make_guest(&inst, &key_c, &svc, Some("m4")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );

        // Fresh (m5, key_D) verifies; same-marker key swap (m5, key_E) fails and retires m5 + key_D + key_E!
        let key_d = gen_key().public_key().clone();
        let key_e = gen_key().public_key().clone();
        let b4 = dir
            .publish(
                space.clone(),
                env.clone(),
                TargetInput::Running(Box::new(make_guest(&inst, &key_d, &svc, Some("m5")))),
                &channels,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            dir.publish(
                space.clone(),
                env.clone(),
                TargetInput::Running(Box::new(make_guest(&inst, &key_e, &svc, Some("m5")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );
        assert!(dir.by_binding(&b4).is_none());
        assert_eq!(
            dir.publish(
                space.clone(),
                env.clone(),
                TargetInput::Running(Box::new(make_guest(&inst, &key_d, &svc, Some("m5")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );

        // Dropping start_marker (Some -> None) fails both with history and on fresh Prepared.
        let key_f = gen_key().public_key().clone();
        assert_eq!(
            dir.publish(
                space.clone(),
                env.clone(),
                TargetInput::Running(Box::new(make_guest(&inst, &key_f, &svc, None))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );

        let env2 = security::id();
        let inst2 = security::id();
        let key_g = gen_key().public_key().clone();
        let key_h = gen_key().public_key().clone();
        let b_fresh = dir
            .publish(
                space.clone(),
                env2.clone(),
                TargetInput::Running(Box::new(make_guest(&inst2, &key_g, &svc, Some("m1")))),
                &channels,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            dir.publish(
                space.clone(),
                env2.clone(),
                TargetInput::Running(Box::new(make_guest(&inst2, &key_h, &svc, None))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );
        assert!(dir.by_binding(&b_fresh).is_none());

        // 1. start_marker: None STILL tracks host-key replay K1 -> K2 -> K1 and None -> Some!
        let env_none = security::id();
        let inst_none = security::id();
        let kn1 = gen_key().public_key().clone();
        let kn2 = gen_key().public_key().clone();
        let kn3 = gen_key().public_key().clone();
        dir.publish(
            space.clone(),
            env_none.clone(),
            TargetInput::Running(Box::new(make_guest(&inst_none, &kn1, &svc, None))),
            &channels,
        )
        .unwrap();
        dir.publish(
            space.clone(),
            env_none.clone(),
            TargetInput::Running(Box::new(make_guest(&inst_none, &kn2, &svc, None))),
            &channels,
        )
        .unwrap();
        assert_eq!(
            dir.publish(
                space.clone(),
                env_none.clone(),
                TargetInput::Running(Box::new(make_guest(&inst_none, &kn1, &svc, None))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );
        // None -> Some with fresh key kn3 works, then replaying kn1 with Some("m2") fails!
        dir.publish(
            space.clone(),
            env_none.clone(),
            TargetInput::Running(Box::new(make_guest(&inst_none, &kn3, &svc, Some("m1")))),
            &channels,
        )
        .unwrap();
        assert_eq!(
            dir.publish(
                space.clone(),
                env_none.clone(),
                TargetInput::Running(Box::new(make_guest(&inst_none, &kn1, &svc, Some("m2")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );

        // 2. TargetInput::Stopped and remove() retire the active witness so pre-stop state cannot resurrect!
        let env_stop = security::id();
        let inst_stop = security::id();
        let ks1 = gen_key().public_key().clone();
        let ks2 = gen_key().public_key().clone();
        dir.publish(
            space.clone(),
            env_stop.clone(),
            TargetInput::Running(Box::new(make_guest(&inst_stop, &ks1, &svc, Some("s1")))),
            &channels,
        )
        .unwrap();
        dir.publish(
            space.clone(),
            env_stop.clone(),
            TargetInput::Stopped,
            &channels,
        )
        .unwrap();
        assert_eq!(
            dir.publish(
                space.clone(),
                env_stop.clone(),
                TargetInput::Running(Box::new(make_guest(&inst_stop, &ks1, &svc, Some("s1")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );
        // A fresh boot (s2, ks2) after Stopped succeeds, and remove() also retires (s2, ks2).
        dir.publish(
            space.clone(),
            env_stop.clone(),
            TargetInput::Running(Box::new(make_guest(&inst_stop, &ks2, &svc, Some("s2")))),
            &channels,
        )
        .unwrap();
        dir.remove(&env_stop, &channels);
        assert_eq!(
            dir.publish(
                space.clone(),
                env_stop.clone(),
                TargetInput::Running(Box::new(make_guest(&inst_stop, &ks2, &svc, Some("s2")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );

        // 3. Aliasing the same active instance_id across two environment_ids revokes BOTH!
        let env_a = security::id();
        let env_b = security::id();
        let space_b = security::id();
        let inst_shared = security::id();
        let ka = gen_key().public_key().clone();
        let kb = gen_key().public_key().clone();
        let ba = dir
            .publish(
                space.clone(),
                env_a.clone(),
                TargetInput::Running(Box::new(make_guest(&inst_shared, &ka, &svc, Some("a1")))),
                &channels,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            dir.publish(
                space_b,
                env_b.clone(),
                TargetInput::Running(Box::new(make_guest(&inst_shared, &kb, &svc, Some("b1")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );
        assert!(dir.by_binding(&ba).is_none());
        assert!(matches!(
            dir.get(&env_a).unwrap().state,
            TargetState::Unverified(None)
        ));
        assert!(matches!(
            dir.get(&env_b).unwrap().state,
            TargetState::Unverified(None)
        ));

        // 4. Prepared -> Unverified -> Stopped and Prepared -> Unverified -> remove() both retire active witness!
        let env_u_stop = security::id();
        let inst_u_stop = security::id();
        let ku1 = gen_key().public_key().clone();
        dir.publish(
            space.clone(),
            env_u_stop.clone(),
            TargetInput::Running(Box::new(make_guest(&inst_u_stop, &ku1, &svc, Some("u1")))),
            &channels,
        )
        .unwrap();
        dir.publish(
            space.clone(),
            env_u_stop.clone(),
            TargetInput::Unverified,
            &channels,
        )
        .unwrap();
        dir.publish(
            space.clone(),
            env_u_stop.clone(),
            TargetInput::Stopped,
            &channels,
        )
        .unwrap();
        assert_eq!(
            dir.publish(
                space.clone(),
                env_u_stop.clone(),
                TargetInput::Running(Box::new(make_guest(&inst_u_stop, &ku1, &svc, Some("u1")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );

        let env_u_rem = security::id();
        let inst_u_rem = security::id();
        let ku2 = gen_key().public_key().clone();
        dir.publish(
            space.clone(),
            env_u_rem.clone(),
            TargetInput::Running(Box::new(make_guest(&inst_u_rem, &ku2, &svc, Some("u2")))),
            &channels,
        )
        .unwrap();
        dir.publish(
            space.clone(),
            env_u_rem.clone(),
            TargetInput::Unverified,
            &channels,
        )
        .unwrap();
        dir.remove(&env_u_rem, &channels);
        assert_eq!(
            dir.publish(
                space.clone(),
                env_u_rem,
                TargetInput::Running(Box::new(make_guest(&inst_u_rem, &ku2, &svc, Some("u2")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );

        // 5. Aliasing while owner is transiently Unverified triggers WitnessViolation and demotes both!
        let env_u_owner = security::id();
        let env_u_thief = security::id();
        let space_thief = security::id();
        let inst_u_alias = security::id();
        let ku3 = gen_key().public_key().clone();
        dir.publish(
            space.clone(),
            env_u_owner.clone(),
            TargetInput::Running(Box::new(make_guest(&inst_u_alias, &ku3, &svc, Some("u3")))),
            &channels,
        )
        .unwrap();
        dir.publish(
            space.clone(),
            env_u_owner.clone(),
            TargetInput::Unverified,
            &channels,
        )
        .unwrap();
        assert_eq!(
            dir.publish(
                space_thief,
                env_u_thief.clone(),
                TargetInput::Running(Box::new(make_guest(&inst_u_alias, &ku3, &svc, Some("u3")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );
        assert!(matches!(
            dir.get(&env_u_owner).unwrap().state,
            TargetState::Unverified(None)
        ));
        assert!(matches!(
            dir.get(&env_u_thief).unwrap().state,
            TargetState::Unverified(None)
        ));
        // Owner can no longer recover with the compromised witness after aliasing violation.
        assert_eq!(
            dir.publish(
                space.clone(),
                env_u_owner,
                TargetInput::Running(Box::new(make_guest(&inst_u_alias, &ku3, &svc, Some("u3")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );

        // 6. Rebuild replacing instance_id (I1 -> I2) retires I1's active witness,
        //    both directly and via an intermediate Unverified state!
        let env_rebuild = security::id();
        let inst_old = security::id();
        let inst_new = security::id();
        let k_old = gen_key().public_key().clone();
        let k_new = gen_key().public_key().clone();
        dir.publish(
            space.clone(),
            env_rebuild.clone(),
            TargetInput::Running(Box::new(make_guest(&inst_old, &k_old, &svc, Some("r1")))),
            &channels,
        )
        .unwrap();
        dir.publish(
            space.clone(),
            env_rebuild.clone(),
            TargetInput::Running(Box::new(make_guest(&inst_new, &k_new, &svc, Some("r2")))),
            &channels,
        )
        .unwrap();
        assert_eq!(
            dir.publish(
                space.clone(),
                env_rebuild,
                TargetInput::Running(Box::new(make_guest(&inst_old, &k_old, &svc, Some("r1")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );

        // Sub-case: Prepared(I1) -> Unverified(Some(I1)) -> Prepared(I2) also retires I1!
        let env_rebuild_u = security::id();
        let inst_u_old = security::id();
        let inst_u_new = security::id();
        let ku_old = gen_key().public_key().clone();
        let ku_new = gen_key().public_key().clone();
        dir.publish(
            space.clone(),
            env_rebuild_u.clone(),
            TargetInput::Running(Box::new(make_guest(
                &inst_u_old,
                &ku_old,
                &svc,
                Some("ru1"),
            ))),
            &channels,
        )
        .unwrap();
        dir.publish(
            space.clone(),
            env_rebuild_u.clone(),
            TargetInput::Unverified,
            &channels,
        )
        .unwrap();
        dir.publish(
            space.clone(),
            env_rebuild_u.clone(),
            TargetInput::Running(Box::new(make_guest(
                &inst_u_new,
                &ku_new,
                &svc,
                Some("ru2"),
            ))),
            &channels,
        )
        .unwrap();
        assert_eq!(
            dir.publish(
                space.clone(),
                env_rebuild_u,
                TargetInput::Running(Box::new(make_guest(
                    &inst_u_old,
                    &ku_old,
                    &svc,
                    Some("ru1"),
                ))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );

        // 7. Violation demotion of Prepared(E1, I1) due to aliasing E2's I2 retires I1 too!
        let env_v1 = security::id();
        let env_v2 = security::id();
        let inst_v1 = security::id();
        let inst_v2 = security::id();
        let kv1 = gen_key().public_key().clone();
        let kv2 = gen_key().public_key().clone();
        dir.publish(
            space.clone(),
            env_v1.clone(),
            TargetInput::Running(Box::new(make_guest(&inst_v1, &kv1, &svc, Some("v1")))),
            &channels,
        )
        .unwrap();
        dir.publish(
            space.clone(),
            env_v2,
            TargetInput::Running(Box::new(make_guest(&inst_v2, &kv2, &svc, Some("v2")))),
            &channels,
        )
        .unwrap();
        assert_eq!(
            dir.publish(
                space.clone(),
                env_v1.clone(),
                TargetInput::Running(Box::new(make_guest(&inst_v2, &kv2, &svc, Some("v2")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );
        // Stale publish of I1 must NOT auto-resurrect env_v1 out of post-violation Unverified!
        assert_eq!(
            dir.publish(
                space.clone(),
                env_v1,
                TargetInput::Running(Box::new(make_guest(&inst_v1, &kv1, &svc, Some("v1")))),
                &channels,
            ),
            Err(TargetError::WitnessViolation)
        );

        // Remove clears records cleanly.
        dir.remove(&env, &channels);
        dir.remove(&env2, &channels);
        assert!(dir.get(&env).is_none());
        assert!(dir.get(&env2).is_none());
    }

    #[test]
    fn validate_running_rejects_invalid_fields() {
        let mut dir = TargetDirectory::default();
        let channels = Registry::default();
        let space = security::id();
        let env = security::id();
        let inst = security::id();
        let host = gen_key().public_key().clone();
        let svc = Arc::new(gen_key());

        let base = make_guest(&inst, &host, &svc, None);
        let mut bad_cases = Vec::new();

        let mut g = base.clone();
        g.generation = 0;
        bad_cases.push(g);

        let mut g = base.clone();
        g.generation = MAX_GENERATION + 1;
        bad_cases.push(g);

        let mut g = base.clone();
        g.address.set_port(0);
        bad_cases.push(g);

        let mut g = base.clone();
        g.os_user = "Root".into();
        bad_cases.push(g);

        let mut g = base.clone();
        g.os_user = "root".into();
        bad_cases.push(g);

        let mut g = base.clone();
        g.files.as_mut().unwrap().uid = 0;
        bad_cases.push(g);

        let mut g = base.clone();
        g.files.as_mut().unwrap().roots.clear();
        bad_cases.push(g);

        let mut g = base.clone();
        g.files
            .as_mut()
            .unwrap()
            .roots
            .insert("bad".into(), "/".into());
        bad_cases.push(g);

        let mut g = base.clone();
        g.start_marker = Some(String::new());
        bad_cases.push(g);

        let mut g = base.clone();
        g.start_marker = Some("m".repeat(257));
        bad_cases.push(g);

        for bad in bad_cases {
            assert!(matches!(
                dir.publish(
                    space.clone(),
                    env.clone(),
                    TargetInput::Running(Box::new(bad)),
                    &channels,
                ),
                Err(TargetError::Invalid(_))
            ));
        }
    }

    #[test]
    fn valid_path_b64_enforces_exact_stack_bounds_and_canonical_encoding() {
        let enc = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);

        // Empty path allowed only when `allow_empty` is true.
        assert!(valid_path_b64("", true));
        assert!(!valid_path_b64("", false));

        // Canonical UTF-8 and raw non-UTF-8 Linux segments are accepted.
        assert!(valid_path_b64(&enc(b"a/b/c.txt"), false));
        assert!(valid_path_b64(&enc(&[0xFF, b'/', 0xFE]), false));

        // Exact segment bound: 255 bytes ok, 256 bytes rejected.
        let seg255 = vec![b'a'; MAX_SEGMENT_BYTES];
        let seg256 = vec![b'a'; MAX_SEGMENT_BYTES + 1];
        assert!(valid_path_b64(&enc(&seg255), false));
        assert!(!valid_path_b64(&enc(&seg256), false));

        // Exact path bound: 4095 bytes (5460 b64 chars) ok, 4096 bytes (5462 b64 chars) rejected.
        // Build 16 segments of 255 bytes separated by 15 '/' = 4095 bytes.
        let mut path4095 = Vec::with_capacity(MAX_PATH_BYTES);
        for i in 0..16 {
            if i > 0 {
                path4095.push(b'/');
            }
            path4095.extend_from_slice(&[b'x'; 255]);
        }
        assert_eq!(path4095.len(), MAX_PATH_BYTES);
        let enc4095 = enc(&path4095);
        assert_eq!(enc4095.len(), 5460);
        assert!(valid_path_b64(&enc4095, false));

        // 4096 bytes: 15*255 + 15*'/' + 255 + '/a' -> trim last segment to 254 + "/a" = 4096.
        let mut path4096 = path4095;
        path4096.pop();
        path4096.extend_from_slice(b"/a");
        assert_eq!(path4096.len(), MAX_PATH_BYTES + 1);
        let enc4096 = enc(&path4096);
        assert_eq!(enc4096.len(), 5462);
        assert!(!valid_path_b64(&enc4096, false));

        // Non-canonical base64url (non-zero trailing bits, padding, standard alphabet) rejected.
        assert!(!valid_path_b64("YR", false));
        assert!(!valid_path_b64("YQ==", false));
        assert!(!valid_path_b64("a+b/", false));

        // Absolute, trailing slash, empty segment, `.`, `..`, and NUL byte rejected.
        for bad in [
            b"/abs".as_slice(),
            b"a/",
            b"a//b",
            b".",
            b"..",
            b"a/./b",
            b"a/../b",
            b"a\0b",
        ] {
            assert!(
                !valid_path_b64(&enc(bad), true),
                "invalid path {bad:?} must be rejected"
            );
        }
    }
}
