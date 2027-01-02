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
    channels::{Registry, TaskTracker},
    clock::Clock,
    contract::{Result, UNAVAILABLE},
};
use crate::{
    Status,
    sites::Collector,
    store::{DirectoryLock, Store},
    targets::{TargetError, TargetInput},
};

type Job = Box<dyn FnOnce(&mut Owner) + Send>;

#[derive(Default)]
struct Queue {
    ordinary: VecDeque<Job>,
    priority: VecDeque<Job>,
    /// Dedicated control-plane lane for authoritative target publications and
    /// retirements so background reconciles never starve the 16-slot HTTP
    /// revocation lane and target retirements are never dropped as queue-full.
    targets: VecDeque<Job>,
    stopping: bool,
    drained: bool,
    aborted: bool,
}

#[derive(Clone)]
pub(crate) struct Access {
    queue: Arc<Mutex<Queue>>,
    worker: Thread,
    pub(super) computations: Arc<Semaphore>,
    #[cfg(test)]
    pub(super) pauses: Arc<Mutex<VecDeque<super::tests::Pause>>>,
    pub(super) stopped: watch::Receiver<()>,
    pub(crate) tasks: Arc<TaskTracker>,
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

    async fn call_target<T: Send + 'static>(
        &self,
        command: impl FnOnce(&mut Owner) -> std::result::Result<T, TargetError> + Send + 'static,
    ) -> std::result::Result<T, TargetError> {
        let (reply, result) = oneshot::channel();
        {
            let mut queue = self.queue.lock().unwrap();
            if queue.stopping || self.stopped.has_changed().is_err() {
                return Err(TargetError::Stopping);
            }
            queue.targets.push_back(Box::new(move |owner| {
                let _ = reply.send(command(owner));
            }));
        }
        self.worker.unpark();
        result.await.map_err(|_| TargetError::Stopping)?
    }
}

pub struct Hub {
    pub(crate) access: Access,
    pub(crate) origin: String,
    status: Status,
    handle: Option<JoinHandle<anyhow::Result<()>>>,
    collector: Option<Collector>,
    directory: Option<Arc<DirectoryLock>>,
    channels: Arc<Registry>,
    #[cfg(test)]
    shutdown_audit_latched: Arc<std::sync::atomic::AtomicBool>,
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
        let directory = Arc::new(directory);
        // Also join before unlock if spawning the access worker fails.
        let (sites, collector) = monitoring;
        let queue = Arc::new(Mutex::new(Queue::default()));
        let requests = queue.clone();
        let channels = Arc::new(Registry::default());
        let registry = channels.clone();
        let public = origin.to_owned();
        let store_id = status.store_id.clone();
        let owner_dir = directory.clone();
        #[cfg(test)]
        let shutdown_audit_latched = Arc::new(std::sync::atomic::AtomicBool::new(false));
        #[cfg(test)]
        let owner_latched = shutdown_audit_latched.clone();
        let handle = thread::Builder::new()
            .name("access".into())
            .spawn(move || {
                let owner = Owner::new(
                    db,
                    store_id,
                    history_id,
                    public,
                    clock,
                    registry,
                    sites,
                    owner_dir,
                    #[cfg(test)]
                    owner_latched,
                );
                run(requests, owner, life)
            })?;
        let tasks = Arc::new(TaskTracker::default());
        let access = Access {
            queue,
            worker: handle.thread().clone(),
            computations: Arc::new(Semaphore::new(2)),
            #[cfg(test)]
            pauses: Arc::default(),
            stopped,
            tasks,
        };
        Ok(Self {
            access,
            origin: origin.to_owned(),
            status,
            handle: Some(handle),
            directory: Some(directory),
            collector: Some(collector),
            channels,
            #[cfg(test)]
            shutdown_audit_latched,
        })
    }
}

/// Cloneable handle for publishing or removing authoritative guest targets
/// inside the single owner while `serve` holds `Hub`.
#[derive(Clone)]
pub struct TargetControl {
    access: Access,
}

impl TargetControl {
    /// Publish or update an authoritative guest target inside the single owner.
    /// Any superseded version is retired before the replacement is exposed.
    ///
    /// Note: any start-witness violation for the same `instance_id` (reusing a
    /// retired host key, changing `start_marker` while reusing a host key,
    /// swapping the host key under the same marker, dropping a previously seen
    /// marker to `None`, rolling back to a superseded/stopped marker, or
    /// aliasing an active `instance_id` across environments) retires affected
    /// bindings and witness history, demotes affected environments to
    /// `TargetInput::Unverified`, and returns `Err(TargetError::WitnessViolation)`.
    pub async fn set(
        &self,
        space_id: String,
        environment_id: String,
        input: TargetInput,
    ) -> std::result::Result<Option<String>, TargetError> {
        self.access
            .call_target(move |owner| {
                owner
                    .targets
                    .publish(space_id, environment_id, input, &owner.channels)
            })
            .await
    }

    /// Remove an authoritative guest target after retiring any active version.
    pub async fn remove(&self, environment_id: String) -> std::result::Result<(), TargetError> {
        self.access
            .call_target(move |owner| {
                owner.targets.remove(&environment_id, &owner.channels);
                Ok(())
            })
            .await
    }
}

impl Hub {
    pub fn status(&self) -> &Status {
        &self.status
    }

    /// Obtain a cloneable handle for updating authoritative guest targets
    /// while `serve` owns `Hub`.
    pub fn targets(&self) -> TargetControl {
        TargetControl {
            access: self.access.clone(),
        }
    }

    /// Publish or update an authoritative guest target inside the single owner.
    /// Convenience wrapper over `self.targets().set(...)` for unit tests.
    #[cfg(test)]
    pub(super) async fn set_target(
        &self,
        space_id: String,
        environment_id: String,
        input: TargetInput,
    ) -> std::result::Result<Option<String>, TargetError> {
        self.targets().set(space_id, environment_id, input).await
    }

    #[cfg(test)]
    pub(super) fn freeze_sites(&mut self) {
        if let Some(collector) = &mut self.collector {
            collector.join().unwrap();
        }
    }

    pub(crate) fn stop(&self) {
        // Never wait on an in-flight database operation to stop forwarding.
        let mut queue = self.access.queue.lock().unwrap();
        queue.stopping = true;
        self.channels.stop();
        if let Some(collector) = &self.collector {
            collector.stop();
        }
        drop(queue);
        self.access.worker.unpark();
    }

    pub(crate) async fn wait_ssh_drained(&self) {
        self.access.tasks.wait_drained().await;
    }

    #[cfg(test)]
    pub(crate) fn shutdown_audit_latched(&self) -> bool {
        self.shutdown_audit_latched
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) async fn owner_lost(&self) {
        let _ = self.access.stopped.clone().changed().await;
    }

    pub async fn shutdown(mut self) -> anyhow::Result<()> {
        self.stop();
        // Give active background SSH/pump tasks a bounded window to drop their
        // SlotHolder/DirectoryLock clones so Owner records `close(shutdown)` and
        // releases the store lock cleanly even when `shutdown()` is called directly
        // or after an abnormal server exit.
        let _ = tokio::time::timeout(Duration::from_secs(1), self.wait_ssh_drained()).await;
        {
            let mut queue = self.access.queue.lock().unwrap();
            queue.drained = true;
        }
        self.access.worker.unpark();

        let mut collector = self.collector.take();
        let handle = self.handle.take();
        let (worker_result, collector_result) = tokio::task::spawn_blocking(move || {
            let collector_res = match collector.as_mut() {
                Some(c) => c.join(),
                None => Ok(()),
            };
            let worker_res = match handle {
                Some(h) => h
                    .join()
                    .map_err(|_| anyhow::anyhow!("Access worker failed"))
                    .and_then(|res| res),
                None => Ok(()),
            };
            (worker_res, collector_res)
        })
        .await
        .map_err(|_| anyhow::anyhow!("Shutdown join task failed"))?;

        // Drop our Access clone's reference to DirectoryLock first so try_unwrap
        // succeeds when no active background tasks hold a clone.
        let dir = self.directory.take();
        drop(self);
        let unlocked = match dir {
            Some(arc) => match Arc::try_unwrap(arc) {
                Ok(lock) => lock.unlock().context("Cannot release the store lock"),
                Err(_) => Ok(()),
            },
            None => Ok(()),
        };
        worker_result.and(collector_result).and(unlocked)
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        if self.handle.is_some() || self.collector.is_some() {
            {
                let mut queue = self.access.queue.lock().unwrap();
                queue.stopping = true;
                queue.aborted = true;
                self.channels.stop();
            }
            if let Some(collector) = &self.collector {
                collector.stop();
            }
            self.access.worker.unpark();
            if let Some(mut collector) = self.collector.take() {
                let _ = collector.join();
            }
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
            // Drop our Arc<DirectoryLock> without calling .unlock() through Deref:
            // if active tasks still hold a clone, the flock stays held until the last
            // task drops; if none remain, DirectoryLock::drop explicitly unlocks it.
            let _ = self.directory.take();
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
        queue.targets.clear();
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
        let (stopping, drained, aborted, priority, target_job, ordinary) = {
            let mut queue = queue.lock().unwrap();
            (
                queue.stopping,
                queue.drained,
                queue.aborted,
                queue.priority.pop_front(),
                queue.targets.pop_front(),
                queue.ordinary.pop_front(),
            )
        };
        owner.maintain(stopping);
        if priority.is_none() && target_job.is_none() && ordinary.is_none() {
            if aborted || (stopping && drained) {
                break;
            }
            // During shutdown drain (stopping && !drained), stay alive to process
            // stop -> close cleanup events until Hub::shutdown signals drained.
            let wait = if stopping {
                Duration::from_millis(50)
            } else {
                Duration::from_millis(200)
            };
            thread::park_timeout(wait);
            continue;
        }
        for job in [priority, target_job, ordinary].into_iter().flatten() {
            job(&mut owner);
            ensure!(
                !owner.failed && owner.db.is_autocommit(),
                "Access state needs offline inspection"
            );
        }
    }
    owner.finish()
}
