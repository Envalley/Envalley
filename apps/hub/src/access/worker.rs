//! The server owns the directory lock. Only this worker owns the live connection.
use anyhow::{Context, ensure};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    thread::{self, JoinHandle, Thread},
    time::Duration,
};
use tokio::sync::{Semaphore, oneshot, watch};
use url::Url;

use super::{
    Owner,
    channels::Registry,
    clock::Clock,
    contract::{Result, UNAVAILABLE},
};
use crate::{
    Status,
    sites::Collector,
    store::{DirectoryLock, Store},
};

type Job = Box<dyn FnOnce(&mut Owner) + Send>;

#[derive(Default)]
struct Queue {
    ordinary: VecDeque<Job>,
    priority: VecDeque<Job>,
    stopping: bool,
}

#[derive(Clone)]
pub(crate) struct Access {
    queue: Arc<Mutex<Queue>>,
    worker: Thread,
    pub(super) computations: Arc<Semaphore>,
    #[cfg(test)]
    pub(super) pauses: Arc<Mutex<VecDeque<super::tests::Pause>>>,
    pub(super) stopped: watch::Receiver<()>,
}

impl Access {
    pub(super) async fn call<T: Send + 'static>(
        &self,
        priority: bool,
        command: impl FnOnce(&mut Owner) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let (reply, result) = oneshot::channel();
        {
            let mut queue = self.queue.lock().unwrap();
            if queue.stopping || self.stopped.has_changed().is_err() {
                return Err(UNAVAILABLE);
            }
            let (lane, limit) = if priority {
                (&mut queue.priority, 16)
            } else {
                (&mut queue.ordinary, 128)
            };
            if lane.len() >= limit {
                return Err(UNAVAILABLE);
            }
            lane.push_back(Box::new(move |owner| {
                // A disconnected client cannot cancel an accepted mutation.
                // Dropping an unclaimed channel handle signals its own cleanup.
                let _ = reply.send(command(owner));
            }));
        }
        self.worker.unpark();
        result.await.unwrap_or(Err(UNAVAILABLE))
    }
}

pub struct Hub {
    pub(crate) access: Access,
    pub(crate) origin: String,
    status: Status,
    handle: Option<JoinHandle<anyhow::Result<()>>>,
    collector: Collector,
    directory: DirectoryLock,
    channels: Arc<Registry>,
}

impl Hub {
    pub fn start(store: Store, origin: &str) -> anyhow::Result<Self> {
        Self::start_at(store, origin, Clock::default())
    }

    pub(super) fn start_at(store: Store, origin: &str, clock: Clock) -> anyhow::Result<Self> {
        let url = Url::parse(origin).context("Invalid public origin")?;
        ensure!(
            url.origin().ascii_serialization() == origin
                && url.port_or_known_default().is_some_and(|p| p > 0)
                && (url.scheme() == "https"
                    || (url.scheme() == "http" && url.host_str() == Some("localhost"))),
            "Use a canonical HTTPS origin or http://localhost with an optional port"
        );
        let (life, stopped) = watch::channel(());
        let monitoring = Collector::start(&store, clock.clone(), stopped.clone())?;
        let Store {
            db,
            owner: directory,
            status,
            history_id,
        } = store;
        // Also join before unlock if spawning the access worker fails.
        let (sites, collector) = monitoring;
        let queue = Arc::new(Mutex::new(Queue::default()));
        let requests = queue.clone();
        let channels = Arc::new(Registry::default());
        let registry = channels.clone();
        let public = origin.to_owned();
        let store_id = status.store_id.clone();
        let handle = thread::Builder::new()
            .name("access".into())
            .spawn(move || {
                let owner = Owner::new(db, store_id, history_id, public, clock, registry, sites);
                run(requests, owner, life)
            })?;
        let access = Access {
            queue,
            worker: handle.thread().clone(),
            computations: Arc::new(Semaphore::new(2)),
            #[cfg(test)]
            pauses: Arc::default(),
            stopped,
        };
        Ok(Self {
            access,
            origin: origin.to_owned(),
            status,
            handle: Some(handle),
            directory,
            collector,
            channels,
        })
    }

    pub fn status(&self) -> &Status {
        &self.status
    }

    #[cfg(test)]
    pub(super) fn freeze_sites(&mut self) {
        self.collector.join().unwrap();
    }

    pub(crate) fn stop(&self) {
        // Never wait on an in-flight database operation to stop forwarding.
        let mut queue = self.access.queue.lock().unwrap();
        queue.stopping = true;
        self.channels.stop();
        self.collector.stop();
        drop(queue);
        self.access.worker.unpark();
    }

    pub(crate) async fn owner_lost(&self) {
        let _ = self.access.stopped.clone().changed().await;
    }

    pub async fn shutdown(mut self) -> anyhow::Result<()> {
        self.stop();
        let joined = self.join();
        let unlocked = self
            .directory
            .unlock()
            .context("Cannot release the store lock");
        joined.and(unlocked)
    }

    fn join(&mut self) -> anyhow::Result<()> {
        let stopped = self.collector.join();
        if let Some(handle) = self.handle.take() {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("Access worker failed"))??;
        }
        stopped
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        if self.handle.is_some() {
            self.stop();
            let _ = self.join();
            let _ = self.directory.unlock();
        }
    }
}

struct Exit {
    queue: Arc<Mutex<Queue>>,
    life: watch::Sender<()>,
    channels: Arc<Registry>,
}

impl Drop for Exit {
    fn drop(&mut self) {
        self.life.send_replace(());
        self.channels.stop();
        let mut queue = self.queue.lock().unwrap();
        queue.stopping = true;
        queue.priority.clear();
        queue.ordinary.clear();
    }
}

fn run(queue: Arc<Mutex<Queue>>, mut owner: Owner, life: watch::Sender<()>) -> anyhow::Result<()> {
    let _exit = Exit {
        queue: queue.clone(),
        life,
        channels: owner.channels.clone(),
    };
    loop {
        let (stopping, priority, ordinary) = {
            let mut queue = queue.lock().unwrap();
            (
                queue.stopping,
                queue.priority.pop_front(),
                queue.ordinary.pop_front(),
            )
        };
        owner.maintain();
        if priority.is_none() && ordinary.is_none() {
            if stopping {
                break;
            }
            // unpark leaves a permit if a command or a completion raced
            // this check. Expiry is independent of request traffic.
            thread::park_timeout(Duration::from_millis(200));
            continue;
        }
        for job in [priority, ordinary].into_iter().flatten() {
            job(&mut owner);
            ensure!(
                !owner.failed && owner.db.is_autocommit(),
                "Access state needs offline inspection"
            );
        }
    }
    owner.finish()
}
