use std::{
    collections::HashMap,
    sync::{Arc, mpsc},
    thread::{self, JoinHandle},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use tokio::{
    runtime::Builder,
    sync::watch,
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval_at},
};

use super::{
    Profile,
    engine::Failure,
    observation::{Observation, Slot},
};
use crate::{
    access::clock::{Clock, Time},
    security::Hash,
    store::Store,
};

const PERIOD: Duration = Duration::from_secs(15);

pub(crate) struct Fleet {
    pub(crate) run_id: String,
    pub(super) slots: HashMap<String, Arc<Slot>>,
}

impl Fleet {
    pub(super) fn read(&self, id: &str, clock: &Clock) -> Option<(Observation, Time)> {
        self.slots.get(id).map(|slot| slot.read(clock))
    }
}

// One executor for all sites, independent of both HTTP and SQLite.
// A table row is immutable until shutdown and owns exactly one timer.
pub(crate) struct Collector {
    cancel: watch::Sender<()>,
    handle: Option<JoinHandle<Result<()>>>,
}

impl Collector {
    pub(crate) fn start(
        store: &Store,
        clock: Clock,
        lost: watch::Receiver<()>,
    ) -> Result<(Fleet, Self)> {
        let mut fleet = Fleet {
            run_id: store.status.run_id.clone(),
            slots: HashMap::new(),
        };
        let mut jobs = Vec::new();
        let mut query = store
            .db
            .prepare("SELECT id, profile, engine_fingerprint FROM sites")?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let hash: Hash = row.get(2)?;
            let profile = Profile::load(&store.owner, row.get_ref(1)?.as_str()?)
                .filter(|profile| profile.expected == hash);
            let slot = Arc::new(Slot::default());
            fleet.slots.insert(row.get(0)?, slot.clone());
            jobs.push((slot, profile));
        }
        let (cancel, stop) = watch::channel(());
        let mut collector = Self {
            cancel,
            handle: None,
        };
        if !jobs.is_empty() {
            let (ready, started) = mpsc::channel();
            collector.handle =
                Some(thread::Builder::new().name("sites".into()).spawn(move || {
                    let runtime = Builder::new_current_thread().enable_all().build()?;
                    ready.send(()).context("Site collector startup cancelled")?;
                    runtime.block_on(run(jobs, clock, stop, lost))
                })?);
            started.recv().context("Cannot start the site collector")?;
        }
        Ok((fleet, collector))
    }

    pub(crate) fn stop(&self) {
        self.cancel.send_replace(());
    }

    pub(crate) fn join(&mut self) -> Result<()> {
        self.stop();
        if let Some(handle) = self.handle.take() {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("Site collector failed"))??;
        }
        Ok(())
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        let _ = self.join();
    }
}

async fn run(
    jobs: Vec<(Arc<Slot>, Option<Profile>)>,
    clock: Clock,
    mut stop: watch::Receiver<()>,
    mut lost: watch::Receiver<()>,
) -> Result<()> {
    let mut tasks = JoinSet::new();
    for (slot, profile) in jobs {
        tasks.spawn(poll(slot, profile, clock.clone()));
    }
    tokio::select! {
        biased;
        _ = stop.changed() => {},
        _ = lost.changed() => {},
        _ = tasks.join_next() => bail!("Site polling stopped unexpectedly"),
    }
    tasks.shutdown().await;
    Ok(())
}

pub(super) async fn poll(slot: Arc<Slot>, profile: Option<Profile>, clock: Clock) {
    let mut due = Instant::now();
    let mut timer = interval_at(due, PERIOD);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut last_boot: Option<Duration> = None;
    loop {
        let tick = timer.tick().await;
        let boot = clock.read().boot;
        let late = tick.saturating_duration_since(due);
        let missed =
            late >= PERIOD || last_boot.is_some_and(|prev| boot.saturating_sub(prev) >= PERIOD * 2);
        let steps = (late.as_nanos() / PERIOD.as_nanos()) + 1;
        due = due
            .checked_add(Duration::from_nanos(
                u64::try_from(steps.saturating_mul(PERIOD.as_nanos())).unwrap_or(u64::MAX),
            ))
            .unwrap_or(tick + PERIOD);
        last_boot = Some(boot);
        if missed {
            slot.break_pair();
        }
        let ticket = slot.start();
        let result = match &profile {
            Some(p) => p.observe(&clock).await,
            None => Err(Failure::Unverified),
        };
        ticket.finish(result, clock.read());
    }
}
