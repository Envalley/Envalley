//! Space-scoped snapshots only. No endpoint, provider ID or credential
//! is present in any type handed to the HTTP serializer.
use serde::Serialize;
use time::format_description::well_known::Rfc3339;

use super::{
    Fleet, Selection,
    observation::{Capabilities, MAX_SAFE, Observation, Snapshot, State},
    selection::{LINUX, Preset, Release, Settings},
};
use crate::{
    access::{
        clock::{Clock, Time},
        contract::{Result, UNAVAILABLE},
    },
    security,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SiteList {
    space_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    membership_id: Option<String>,
    run_id: String,
    release: &'static Release,
    preset: &'static Preset,
    items: Vec<Card>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Card {
    id: String,
    name: String,
    sequence: u64,
    state: State,
    last_attempt_at: Option<String>,
    snapshot: Option<SnapshotView>,
    blockers: Vec<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotView {
    sequence: u64,
    received_at: String,
    age_ms: u64,
    capabilities: Capabilities,
    readings: Readings,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Readings {
    cpu_total: Reading,
    memory_total: Reading,
    cpu_available: Reading,
    memory_available: Reading,
    cpu_load: Reading,
    disk_available: Reading,
    gpu_present: Reading,
    gpu_assignable: Reading,
    container_cpu: Reading,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SelectionResult {
    space_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    membership_id: Option<String>,
    site_id: String,
    run_id: String,
    release_id: &'static str,
    preset_id: Option<String>,
    effective: Settings,
    sequence: u64,
    checked_at: String,
    compatible: bool,
    blockers: Vec<&'static str>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Number {
    Int(u64),
    Float(f64),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Reading {
    source: &'static str,
    scope: &'static str,
    unit: &'static str,
    value: Option<Number>,
    measured_at: Option<String>,
    received_at: Option<String>,
    age_ms: Option<u64>,
    interval_ms: Option<f64>,
}

fn unknown(scope: &'static str, unit: &'static str) -> Reading {
    Reading {
        source: "unavailable",
        scope,
        unit,
        value: None,
        measured_at: None,
        received_at: None,
        age_ms: None,
        interval_ms: None,
    }
}

fn age(now: Time, received: Time) -> u64 {
    now.boot
        .saturating_sub(received.boot)
        .as_millis()
        .min(MAX_SAFE.into()) as u64
}

impl Snapshot {
    fn view(self, now: Time) -> Result<SnapshotView> {
        let received_at = security::timestamp(self.received.utc)?;
        let age_ms = age(now, self.received);
        let total = |unit, value: Option<u64>| match value {
            Some(value) => Reading {
                source: "dockerInfo",
                scope: "engine",
                unit,
                value: Some(Number::Int(value)),
                received_at: Some(received_at.clone()),
                age_ms: Some(age_ms),
                measured_at: None,
                interval_ms: None,
            },
            None => unknown("engine", unit),
        };
        let container_cpu = match self.cpu {
            Some(cpu) => Reading {
                source: "dockerStats",
                scope: "container",
                unit: "percentOfOneCpu",
                value: Some(Number::Float(cpu.percent)),
                measured_at: Some(cpu.measured.format(&Rfc3339).map_err(|_| UNAVAILABLE)?),
                received_at: Some(security::timestamp(cpu.received.utc)?),
                age_ms: Some(age(now, cpu.received)),
                interval_ms: Some(cpu.interval_ms),
            },
            None => unknown("container", "percentOfOneCpu"),
        };
        let readings = Readings {
            cpu_total: total("logicalCpu", self.info.cpu_total),
            memory_total: total("byte", self.info.memory_total),
            cpu_available: unknown("host", "logicalCpu"),
            memory_available: unknown("host", "byte"),
            cpu_load: unknown("host", "percent"),
            disk_available: unknown("storage", "byte"),
            gpu_present: unknown("host", "boolean"),
            gpu_assignable: unknown("engine", "device"),
            container_cpu,
        };
        Ok(SnapshotView {
            sequence: self.sequence,
            received_at,
            age_ms,
            capabilities: self.info.capabilities,
            readings,
        })
    }
}

impl Observation {
    fn card(self, id: String, name: String, now: Time) -> Result<Card> {
        let state = self.state(now);
        let blockers = LINUX.blockers(state, self.snapshot.map(|s| s.info), LINUX.defaults());
        Ok(Card {
            id,
            name,
            sequence: self.sequence,
            state,
            last_attempt_at: self
                .last_attempt
                .map(|t| security::timestamp(t.utc))
                .transpose()?,
            snapshot: self.snapshot.map(|s| s.view(now)).transpose()?,
            blockers,
        })
    }
}

impl Fleet {
    pub(crate) fn list(
        &self,
        clock: &Clock,
        space_id: String,
        membership_id: Option<String>,
        sites: impl Iterator<Item = rusqlite::Result<(String, String)>>,
    ) -> Result<SiteList> {
        let items = sites
            .map(|row| {
                let (id, name) = row?;
                let (observation, now) = self.read(&id, clock).ok_or(UNAVAILABLE)?;
                observation.card(id, name, now)
            })
            .collect::<Result<_>>()?;
        Ok(SiteList {
            space_id,
            membership_id,
            run_id: self.run_id.clone(),
            release: &LINUX.release,
            preset: &LINUX.preset,
            items,
        })
    }

    pub(crate) fn validate(
        &self,
        clock: &Clock,
        space: &str,
        site: &str,
        request: &Selection,
    ) -> Result<SelectionResult> {
        let effective = LINUX.effective(request)?;
        let (observation, now) = self.read(site, clock).ok_or(UNAVAILABLE)?;
        let blockers = LINUX.blockers(
            observation.state(now),
            observation.snapshot.map(|s| s.info),
            effective,
        );
        Ok(SelectionResult {
            space_id: space.to_owned(),
            membership_id: request.membership_id.clone(),
            site_id: site.to_owned(),
            run_id: self.run_id.clone(),
            release_id: &LINUX.release.release_id,
            preset_id: request.preset_id.clone(),
            effective,
            sequence: observation.sequence,
            checked_at: security::timestamp(now.utc)?,
            compatible: blockers.is_empty(),
            blockers,
        })
    }
}
