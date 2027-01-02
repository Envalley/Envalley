use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::observation::{Info, State};
use crate::access::contract::{BAD_REQUEST, Error, Result};

const DESCRIPTION: &[u8] = include_bytes!("linux.json");

pub(super) static LINUX: LazyLock<Linux> = LazyLock::new(|| {
    let mut linux: Linux =
        serde_json::from_slice(DESCRIPTION).expect("Invalid embedded Linux release");
    linux.release.release_id = format!("sha256:{:x}", Sha256::digest(DESCRIPTION));
    linux
});

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Linux {
    pub release: Release,
    pub preset: Preset,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Release {
    #[serde(skip_deserializing)]
    pub release_id: String,
    name: String,
    image: String,
    recipe: String,
    os: String,
    architecture: String,
    parameters: Parameters,
    requirements: Requirements,
    storage: Storage,
    network: String,
    access: Access,
    lifecycle: Lifecycle,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Storage {
    #[serde(rename = "type")]
    kind: String,
    mount: String,
    preserved_on_rebuild: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Access {
    user: String,
    file_roots: Vec<String>,
    requires: Vec<String>,
    ssh_requires: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Lifecycle {
    available: Vec<String>,
    unavailable: Unavailable,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Unavailable {
    create: String,
    start: String,
    stop: String,
    restart: String,
    rebuild: String,
    delete: String,
    web_terminal: String,
    ssh: String,
    files: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Requirements {
    cpu_period: bool,
    cpu_quota: bool,
    memory_limit: bool,
    guest_route_provided: bool,
    privileged: bool,
    gpu: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Parameters {
    cpu: Limit,
    #[serde(rename = "memoryMiB")]
    memory: Limit,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Limit {
    allowed: Vec<u32>,
    default: u32,
    unit: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Preset {
    id: String,
    values: Settings,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    cpu: u32,
    #[serde(rename = "memoryMiB")]
    memory: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Selection {
    pub(crate) release_id: String,
    // Required, even when null.
    #[serde(deserialize_with = "Option::deserialize")]
    pub(super) preset_id: Option<String>,
    #[serde(deserialize_with = "crate::object")]
    parameters: Overrides,
    #[serde(default, deserialize_with = "crate::present")]
    pub(crate) membership_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Overrides {
    #[serde(default, deserialize_with = "crate::present")]
    cpu: Option<u32>,
    #[serde(default, rename = "memoryMiB", deserialize_with = "crate::present")]
    memory: Option<u32>,
}

impl Linux {
    pub fn defaults(&self) -> Settings {
        let limits = &self.release.parameters;
        Settings {
            cpu: limits.cpu.default,
            memory: limits.memory.default,
        }
    }

    pub fn effective(&self, request: &Selection) -> Result<Settings> {
        if !request.release_id.strip_prefix("sha256:").is_some_and(|s| {
            s.len() == 64 && s.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'))
        }) {
            return Err(BAD_REQUEST);
        }
        if request.release_id != self.release.release_id {
            return Err(Error::new(409, "release_changed"));
        }
        let base = match &request.preset_id {
            None => self.defaults(),
            Some(id) if id == &self.preset.id => self.preset.values,
            _ => return Err(BAD_REQUEST),
        };
        let settings = Settings {
            cpu: request.parameters.cpu.unwrap_or(base.cpu),
            memory: request.parameters.memory.unwrap_or(base.memory),
        };
        let allowed = &self.release.parameters;
        if !allowed.cpu.allowed.contains(&settings.cpu)
            || !allowed.memory.allowed.contains(&settings.memory)
        {
            return Err(BAD_REQUEST);
        }
        Ok(settings)
    }

    pub fn blockers(
        &self,
        state: State,
        info: Option<Info>,
        settings: Settings,
    ) -> Vec<&'static str> {
        match state {
            State::Pending => return vec!["pending"],
            State::Offline => return vec!["offline"],
            State::Unverified => return vec!["unverified"],
            State::Stale => return vec!["stale"],
            State::Online => {}
        }
        let Some(info) = info else {
            return vec!["requirementsUnknown"];
        };
        let mut reasons = Vec::new();
        let caps = info.capabilities;
        let release = &self.release;
        let needs = &release.requirements;
        if caps.os.is_none()
            || caps.architecture.is_none()
            || (needs.cpu_period && caps.cpu_period.is_none())
            || (needs.cpu_quota && caps.cpu_quota.is_none())
            || (needs.memory_limit && caps.memory_limit.is_none())
            || info.cpu_total.is_none()
            || info.memory_total.is_none()
        {
            reasons.push("requirementsUnknown");
        }
        if caps.os.is_some_and(|os| os != release.os)
            || caps
                .architecture
                .is_some_and(|arch| arch != release.architecture)
        {
            reasons.push("platformUnsupported");
        }
        if (needs.cpu_period && caps.cpu_period == Some(false))
            || (needs.cpu_quota && caps.cpu_quota == Some(false))
        {
            reasons.push("cpuLimitUnsupported");
        }
        if needs.memory_limit && caps.memory_limit == Some(false) {
            reasons.push("memoryLimitUnsupported");
        }
        if info
            .cpu_total
            .is_some_and(|count| u64::from(settings.cpu) > count)
        {
            reasons.push("cpuExceedsTotal");
        }
        if info
            .memory_total
            .is_some_and(|bytes| u64::from(settings.memory) * 1_048_576 > bytes)
        {
            reasons.push("memoryExceedsTotal");
        }
        if needs.guest_route_provided && !caps.guest_route_provided {
            reasons.push("guestRouteMissing");
        }
        reasons
    }
}
