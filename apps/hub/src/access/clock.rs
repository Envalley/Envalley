use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use rustix::time::{ClockId, clock_gettime};

use crate::security;

// Session expiry has two independent bounds. CLOCK_BOOTTIME includes
// suspend time and is unaffected by changes to the wall clock.
#[derive(Clone, Copy)]
pub(super) struct Time {
    pub utc: i64,
    pub boot: Duration,
}

#[derive(Default, Clone)]
pub(super) struct Clock {
    #[cfg(test)]
    pub controlled: Option<Arc<std::sync::Mutex<Time>>>,
}

impl Clock {
    pub fn read(&self) -> Time {
        #[cfg(test)]
        if let Some(time) = &self.controlled {
            return *time.lock().unwrap();
        }
        let boot = clock_gettime(ClockId::Boottime);
        Time {
            utc: security::now(),
            boot: Duration::new(boot.tv_sec as u64, boot.tv_nsec as u32),
        }
    }
}

pub(super) const LIFETIME: u64 = 12 * 60 * 60;

#[derive(Clone)]
pub(crate) struct Expiry {
    clock: Clock,
    pub(super) utc: i64,
    boot: Duration,
    ended: Arc<AtomicBool>,
}

impl Expiry {
    pub(super) fn new(clock: &Clock) -> Self {
        let start = clock.read();
        Self {
            clock: clock.clone(),
            utc: start.utc + LIFETIME as i64,
            boot: start.boot + Duration::from_secs(LIFETIME),
            ended: Arc::default(),
        }
    }

    // A delayed response must not grant the cookie another full lifetime.
    pub(crate) fn remaining(&self) -> u64 {
        let now = self.clock.read();
        if self.expired(now) {
            return 0;
        }
        let wall = (self.utc - now.utc - 1) as u64;
        wall.min((self.boot - now.boot).as_secs())
    }

    pub(super) fn expired(&self, now: Time) -> bool {
        if now.utc >= self.utc || now.boot >= self.boot {
            self.ended.store(true, Ordering::Release);
        }
        self.ended.load(Ordering::Acquire)
    }
}
