use std::{sync::Mutex, time::Duration};

use serde::{Deserialize, Serialize, de::IgnoredAny};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

use super::{engine::Failure, profile::fingerprint};
use crate::{
    access::clock::{Clock, Time},
    security::Hash,
};

pub(super) const FRESH: Duration = Duration::from_secs(45);
pub(super) const MAX_SAFE: u64 = (1 << 53) - 1;

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Capabilities {
    pub os: Option<&'static str>,
    pub architecture: Option<&'static str>,
    pub cpu_period: Option<bool>,
    pub cpu_quota: Option<bool>,
    pub memory_limit: Option<bool>,
    pub guest_route_provided: bool,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Info {
    pub capabilities: Capabilities,
    pub cpu_total: Option<u64>,
    pub memory_total: Option<u64>,
}

// Malformed optional fields cannot invalidate an unrelated reading or
// turn into a plausible zero. Stream-drain unexpected arrays/objects so a
// large response cannot amplify memory via serde's untagged Content buffer.
trait Scalar {
    type Value;
    fn bool(&self, _: bool) -> Option<Self::Value> {
        None
    }
    fn u64(&self, _: u64) -> Option<Self::Value> {
        None
    }
    fn str(&self, _: &str) -> Option<Self::Value> {
        None
    }
}

struct Opt<S>(S);

impl<'de, S: Scalar> serde::de::Visitor<'de> for Opt<S> {
    type Value = Option<S::Value>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(self.0.bool(v))
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(self.0.u64(v))
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(self.0.str(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(None)
    }
}

struct Bool;
impl Scalar for Bool {
    type Value = bool;
    fn bool(&self, v: bool) -> Option<bool> {
        Some(v)
    }
}

struct Count;
impl Scalar for Count {
    type Value = u64;
    fn u64(&self, v: u64) -> Option<u64> {
        (1..=MAX_SAFE).contains(&v).then_some(v)
    }
}

struct Label(&'static str);

struct Os;
impl Scalar for Os {
    type Value = Label;
    fn str(&self, v: &str) -> Option<Label> {
        match v {
            "linux" => Some(Label("linux")),
            "windows" => Some(Label("windows")),
            "" => None,
            _ => Some(Label("other")),
        }
    }
}

struct Arch;
impl Scalar for Arch {
    type Value = Label;
    fn str(&self, v: &str) -> Option<Label> {
        match v {
            "x86_64" | "amd64" => Some(Label("amd64")),
            "arm64" | "aarch64" => Some(Label("arm64")),
            "" => None,
            _ => Some(Label("other")),
        }
    }
}

fn opt_bool<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    d.deserialize_any(Opt(Bool))
}

fn opt_count<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    d.deserialize_any(Opt(Count))
}

fn opt_os<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Label>, D::Error> {
    d.deserialize_any(Opt(Os))
}

fn opt_arch<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Label>, D::Error> {
    d.deserialize_any(Opt(Arch))
}

impl Info {
    pub fn parse(bytes: &[u8], expected: Hash, guest_route_provided: bool) -> Option<Self> {
        #[derive(Deserialize)]
        struct Fields {
            #[serde(rename = "ID")]
            id: String,
            #[serde(rename = "OSType", default, deserialize_with = "opt_os")]
            os: Option<Label>,
            #[serde(rename = "Architecture", default, deserialize_with = "opt_arch")]
            arch: Option<Label>,
            #[serde(rename = "CpuCfsPeriod", default, deserialize_with = "opt_bool")]
            period: Option<bool>,
            #[serde(rename = "CpuCfsQuota", default, deserialize_with = "opt_bool")]
            quota: Option<bool>,
            #[serde(rename = "MemoryLimit", default, deserialize_with = "opt_bool")]
            memory: Option<bool>,
            #[serde(rename = "NCPU", default, deserialize_with = "opt_count")]
            cpus: Option<u64>,
            #[serde(rename = "MemTotal", default, deserialize_with = "opt_count")]
            bytes: Option<u64>,
        }
        let fields: Fields = crate::json_object(bytes)?;
        if fingerprint(&fields.id) != Some(expected) {
            return None;
        }
        Some(Self {
            capabilities: Capabilities {
                os: fields.os.map(|label| label.0),
                architecture: fields.arch.map(|label| label.0),
                cpu_period: fields.period,
                cpu_quota: fields.quota,
                memory_limit: fields.memory,
                guest_route_provided,
            },
            cpu_total: fields.cpus,
            memory_total: fields.bytes,
        })
    }
}

#[derive(Clone, Copy)]
pub(super) struct Point {
    pub measured: OffsetDateTime,
    pub received: Time,
    pub usage: u64,
}

impl Point {
    pub fn parse(bytes: &[u8], id: &str, received: Time) -> Option<Self> {
        #[derive(Deserialize)]
        struct Stats {
            id: String,
            os_type: String,
            read: String,
            #[serde(deserialize_with = "super::object")]
            cpu_stats: CpuStats,
        }
        #[derive(Deserialize)]
        struct CpuStats {
            #[serde(deserialize_with = "super::object")]
            cpu_usage: Usage,
        }
        #[derive(Deserialize)]
        struct Usage {
            total_usage: u64,
        }
        let stats: Stats = crate::json_object(bytes)?;
        if stats.id != id || stats.os_type != "linux" {
            return None;
        }
        let measured = OffsetDateTime::parse(&stats.read, &Rfc3339)
            .ok()?
            .checked_to_offset(UtcOffset::UTC)?;
        if measured.year() <= 1 {
            return None;
        }
        Some(Self {
            measured,
            received,
            usage: stats.cpu_stats.cpu_usage.total_usage,
        })
    }

    fn since(self, before: Self) -> Option<Cpu> {
        let ns = u64::try_from((self.measured - before.measured).whole_nanoseconds()).ok()?;
        if !(1_000_000..45_000_000_000).contains(&ns)
            || self.received.boot.saturating_sub(before.received.boot) >= FRESH
        {
            return None;
        }
        let delta = self.usage.checked_sub(before.usage)?;
        Some(Cpu {
            percent: 100.0 * delta as f64 / ns as f64,
            interval_ms: ns as f64 / 1_000_000.0,
            measured: self.measured,
            received: self.received,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Cpu {
    pub percent: f64,
    pub interval_ms: f64,
    pub measured: OffsetDateTime,
    pub received: Time,
}

pub(super) struct Sample {
    pub info: Info,
    pub received: Time,
    pub point: Option<Point>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Snapshot {
    pub sequence: u64,
    pub received: Time,
    pub info: Info,
    pub cpu: Option<Cpu>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum State {
    Pending,
    Online,
    Offline,
    Unverified,
    Stale,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Observation {
    pub sequence: u64,
    pub last_attempt: Option<Time>,
    pub snapshot: Option<Snapshot>,
    failure: Option<Failure>,
}

impl Observation {
    pub fn state(&self, now: Time) -> State {
        match (self.failure, self.snapshot) {
            (Some(Failure::Offline), _) => State::Offline,
            (Some(Failure::Unverified), _) => State::Unverified,
            (None, None) => State::Pending,
            (None, Some(snapshot)) if now.boot.saturating_sub(snapshot.received.boot) >= FRESH => {
                State::Stale
            }
            _ => State::Online,
        }
    }
}

#[derive(Default)]
struct Entry {
    issued: u64,
    last: Observation,
    previous: Option<Point>,
    latest_read: Option<OffsetDateTime>,
}

// One slot per immutable binding per run. A ticket borrows its particular
// slot and is consumed on completion. It cannot be replayed or redirected.
#[derive(Default)]
pub(super) struct Slot(Mutex<Entry>);

pub(super) struct Ticket<'a> {
    slot: &'a Slot,
    number: u64,
}

impl Slot {
    pub fn start(&self) -> Ticket<'_> {
        let mut entry = self.0.lock().unwrap();
        entry.issued += 1;
        Ticket {
            slot: self,
            number: entry.issued,
        }
    }

    pub fn break_pair(&self) {
        self.0.lock().unwrap().previous = None;
    }

    pub fn read(&self, clock: &Clock) -> (Observation, Time) {
        let entry = self.0.lock().unwrap();
        (entry.last, clock.read())
    }
}

impl Ticket<'_> {
    pub fn finish(self, result: Result<Sample, Failure>, now: Time) {
        let mut entry = self.slot.0.lock().unwrap();
        if self.number != entry.issued {
            return;
        }
        entry.last.sequence = self.number;
        entry.last.last_attempt = Some(now);
        entry.last.failure = result.as_ref().err().copied();
        let before = entry.previous.take();
        if let Ok(sample) = result {
            let stale_gap = entry.last.snapshot.is_some_and(|prev| {
                sample.received.boot.saturating_sub(prev.received.boot) >= FRESH
            });
            // A gap breaks the pair, but does not make old stats new again.
            if let Some(point) = sample.point
                && entry.latest_read.is_none_or(|old| point.measured > old)
            {
                entry.latest_read = Some(point.measured);
                entry.previous = Some(point);
            }
            let cpu = (!stale_gap)
                .then(|| entry.previous.zip(before))
                .flatten()
                .and_then(|(point, old)| point.since(old));
            entry.last.snapshot = Some(Snapshot {
                sequence: self.number,
                received: sample.received,
                info: sample.info,
                cpu,
            });
        }
    }
}
